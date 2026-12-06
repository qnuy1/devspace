// [xh] CAO-style MCP Events (events/list, events/subscribe, events/unsubscribe)
// with signed webhook delivery, fed by the agent-events.jsonl journal (v1). Events are low-trust signals.
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { closeSync, fstatSync, mkdirSync, openSync, readFileSync, readSync, renameSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import {
  EVENT_DEFINITIONS, EVENT_NAMES, ValidationError, canonicalArguments, envelope, fromJournalLine, matches,
  type EventArguments, type XhEvent,
} from "./events.js";
import { RoutineNotifier, loadRoutineConfig, type Fire, type RoutineRecord, type SinkState } from "./routine.js";
import { GuardError, httpsTransport, parseCallback, pin, systemResolver, type Resolver, type Transport } from "./netguard.js";
import { SecretError, decodeSecret, webhookHeaders } from "./signing.js";

export const VERIFICATION_ERROR = -32015;
const INVALID_REQUEST = -32600;
const INVALID_PARAMS = -32602;
const INTERNAL = -32603;
const FORBIDDEN = -32003;
const NOT_FOUND = -32004;
const PERMANENT_GUARD_REASONS = new Set(["invalid_url", "blocked_port", "ip_literal"]);
const READ_CHUNK = 1024 * 1024;
const MAX_CHUNKS_PER_TICK = 8;
const SEEN_LIMIT = 20_000;
const FINGERPRINT_BYTES = 4096; // the first line (journal lines carry a unique id), capped
const MAX_ENVELOPE = 256 * 1024;
const RECENT_LIMIT = 200;

export interface XhConfig {
  journal: string;
  project: string;
  statePath: string;
  allowedPorts: ReadonlySet<number>;
  subscriptionTtlSec: number;
  rotationWindowSec: number;
  maxAttempts: number;
  backoffBaseSec: number;
  backoffCapSec: number;
  timeoutMs: number;
  pollMs: number;
  /** claude_routine sinks (Claude window wake-up); missing file = off. Shared format with agent_events.py notify. */
  routineConfig?: string;
}

export function configFromEnv(env: NodeJS.ProcessEnv = process.env): XhConfig | undefined {
  // Off by default: an installed fork is plain DevSpace until XH_EVENTS_ENABLED=1 (see XH.md, xh/events.sh).
  if (env.XH_EVENTS_ENABLED !== "1") return undefined;
  const journal = env.XH_EVENTS_JOURNAL || "/home/MyWorkspace/jeecgbootXH/ai-rd-system/logs/events/agent-events.jsonl";

  return {
    journal,
    project: env.XH_EVENTS_PROJECT || "jeecgbootXH",
    statePath: env.XH_EVENTS_STATE || join(homedir(), ".devspace", "xh-events-state.json"),
    allowedPorts: new Set((env.XH_EVENTS_ALLOWED_PORTS || "443").split(",").map(Number).filter(Number.isInteger)),
    // Short TTL: the borrowed DevSpace grant is only checked at subscribe/renew time, so a revoked grant
    // stops receiving events within one TTL.
    subscriptionTtlSec: Number(env.XH_EVENTS_SUBSCRIPTION_TTL_SECONDS || 3600),
    rotationWindowSec: 600,
    maxAttempts: Number(env.XH_EVENTS_MAX_ATTEMPTS || 8),
    backoffBaseSec: 5,
    backoffCapSec: 3600,
    timeoutMs: 10_000,
    pollMs: 2_000,
    routineConfig: env.XH_EVENTS_ROUTINE_CONFIG || "/etc/ai-agent-events/notify.json",
  };
}

interface SecretEntry {
  secret: string;
  retireAt: number | null;
}

interface Subscription {
  id: string;
  generation: number;
  principal: string;
  name: string;
  arguments: EventArguments;
  url: string;
  secrets: SecretEntry[];
  refreshBefore: number;
  status: "active" | "gone" | "unsubscribed";
}

interface OutboxRow {
  id: string;
  subscriptionId: string;
  generation: number;
  eventId: string;
  body: string;
  attempts: number;
  nextAt: number;
  status: "pending" | "delivered" | "failed" | "cancelled";
  reason?: string;
}

interface JournalPos {
  status: "uninit" | "missing" | "tracking";
  inode: number | null;
  offset: number;
  fingerprint: string | null;
}

interface State {
  version: 2;
  journal: JournalPos;
  subscriptions: Record<string, Subscription>;
  outbox: OutboxRow[];
  seen: string[];
  routine?: Record<string, SinkState>;
}

export class RpcError extends Error {
  readonly code: number;
  readonly data?: Record<string, unknown>;

  constructor(code: number, message: string, data?: Record<string, unknown>) {
    super(message);
    this.code = code;
    this.data = data;
  }
}

export class StateError extends Error {}

/** Journal fields the Claude summary uses; kind/status come from the already-validated event. */
function routineRecord(line: string, event: XhEvent): RoutineRecord {
  const rec = JSON.parse(line) as Record<string, unknown>;
  const str = (v: unknown, n: number) => (typeof v === "string" && v ? v.replace(/\s+/g, " ").slice(0, n) : undefined);

  return { id: event.id, at: str(rec.at, 40), kind: event.data.kind, source: str(rec.source, 20), card: event.data.scene_id ?? undefined,
    name: str(rec.name, 120), status: str(rec.status, 60), detail: event.data.excerpt ?? undefined };
}

export function subscriptionId(principal: string, url: string, name: string, args: EventArguments): string {
  return `sub_${createHash("sha256").update(JSON.stringify([principal, url, name, args])).digest("hex").slice(0, 32)}`;
}

function freshState(): State {
  return { version: 2, journal: { status: "uninit", inode: null, offset: 0, fingerprint: null }, subscriptions: {}, outbox: [], seen: [] };
}

function errorCode(error: unknown): string | undefined {
  return error && typeof error === "object" && "code" in error ? String((error as { code: unknown }).code) : undefined;
}

export class XhEventService {
  readonly cfg: XhConfig;
  private readonly transport: Transport;
  private readonly resolver: Resolver;
  private readonly now: () => number;
  private readonly log: (msg: string) => void;
  private state: State;
  private seenSet: Set<string>;
  private ingestTimer: NodeJS.Timeout | undefined;
  private deliverTimer: NodeJS.Timeout | undefined;
  private delivering = false;
  private lastError: string | null = null;
  private readonly recentEvents: XhEvent[] = [];
  private routine: RoutineNotifier | null = null;

  constructor(cfg: XhConfig, transport: Transport = httpsTransport, resolver: Resolver = systemResolver,
    now: () => number = Date.now, log: (msg: string) => void = () => {}, routineFire?: Fire) {
    this.cfg = cfg;
    this.transport = transport;
    this.resolver = resolver;
    this.now = now;
    this.log = log;
    this.state = this.load();
    this.seenSet = new Set(this.state.seen);
    this.baseline();
    if (cfg.routineConfig) {
      // Isolated: a bad routine config only turns off Claude wake-up, never the rest.
      try {
        const rc = loadRoutineConfig(cfg.routineConfig);
        if (rc) {
          this.state.routine ??= {};
          this.routine = new RoutineNotifier(rc, this.state.routine, routineFire, now, log);
          log(`claude wake-up on: ${rc.sinks.map((x) => x.id).join(",")}`);
        } else {
          log(`claude wake-up off: ${cfg.routineConfig} not found`);
        }
      } catch (error) {
        log(`claude wake-up off: ${error instanceof Error ? error.message : String(error)}`);
      }
    }
  }

  /** Only a missing file starts fresh; any other read or parse error refuses to run (state is never overwritten). */
  private load(): State {
    let text: string;
    try {
      text = readFileSync(this.cfg.statePath, "utf8");
    } catch (error) {
      if (errorCode(error) === "ENOENT") return freshState();
      throw new StateError(`state unreadable: ${errorCode(error) ?? "error"}`);
    }
    let parsed: State;
    try {
      parsed = JSON.parse(text) as State;
    } catch {
      throw new StateError("state is not valid JSON");
    }
    if (parsed?.version !== 2 || !parsed.journal || !parsed.subscriptions || !Array.isArray(parsed.outbox)) {
      throw new StateError("state has an unknown shape");
    }

    return { ...parsed, seen: Array.isArray(parsed.seen) ? parsed.seen : [] };
  }

  private save(): void {
    this.state.seen = [...this.seenSet].slice(-SEEN_LIMIT);
    this.seenSet = new Set(this.state.seen);
    mkdirSync(dirname(this.cfg.statePath), { recursive: true, mode: 0o700 });
    const tmp = `${this.cfg.statePath}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
    writeFileSync(tmp, JSON.stringify(this.state), { mode: 0o600 });
    renameSync(tmp, this.cfg.statePath);
  }

  /** First start: events already in the journal are history (replay:false). A missing journal means
   * everything that later appears in it is new. Runs before any subscription can be accepted. */
  private baseline(): void {
    if (this.state.journal.status !== "uninit") return;
    let fd: number;
    try {
      fd = openSync(this.cfg.journal, "r");
    } catch (error) {
      if (errorCode(error) !== "ENOENT") throw error;
      this.state.journal = { status: "missing", inode: null, offset: 0, fingerprint: null };
      this.save();

      return;
    }
    try {
      const st = fstatSync(fd);
      const lastNewline = this.lastNewlineBefore(fd, st.size);
      this.state.journal = { status: "tracking", inode: st.ino, offset: lastNewline, fingerprint: this.fingerprint(fd, lastNewline) };
    } finally {
      closeSync(fd);
    }
    this.save();
  }

  private lastNewlineBefore(fd: number, size: number): number {
    const span = Math.min(size, READ_CHUNK);
    const buf = Buffer.alloc(span);
    const n = readSync(fd, buf, 0, span, size - span);
    const idx = buf.subarray(0, n).lastIndexOf(0x0a);

    return idx < 0 ? (size > span ? size : 0) : size - span + idx + 1;
  }

  /** Hash of the first line (within the bytes already consumed), so a rewritten file is noticed even on the same inode. */
  private fingerprint(fd: number, limit: number): string | null {
    const span = Math.min(limit, FINGERPRINT_BYTES);
    if (span <= 0) return null;
    const buf = Buffer.alloc(span);
    const n = readSync(fd, buf, 0, span, 0);
    const nl = buf.subarray(0, n).indexOf(0x0a);

    return createHash("sha256").update(buf.subarray(0, nl < 0 ? n : nl + 1)).digest("hex");
  }

  start(): void {
    if (this.ingestTimer) return;
    this.ingestTimer = setInterval(() => this.safeIngest(), this.cfg.pollMs);
    this.deliverTimer = setInterval(() => void this.safeDeliver(), 1000);
    this.ingestTimer.unref();
    this.deliverTimer.unref();
  }

  stop(): void {
    clearInterval(this.ingestTimer);
    clearInterval(this.deliverTimer);
    this.ingestTimer = undefined;
    this.deliverTimer = undefined;
  }

  private note(error: unknown, where: string): void {
    const msg = `${where}: ${error instanceof Error ? error.message : String(error)}`;
    if (msg !== this.lastError) this.log(`events ${msg}`);
    this.lastError = msg;
  }

  private safeIngest(): void {
    try {
      this.ingestJournal();
      if (this.lastError?.startsWith("ingest")) this.lastError = null;
    } catch (error) {
      this.note(error, "ingest");
    }
  }

  private async safeDeliver(): Promise<void> {
    try {
      await this.deliverDue();
    } catch (error) {
      this.note(error, "deliver");
    }
    try {
      if (this.routine && await this.routine.flush()) this.save();
    } catch (error) {
      this.note(error, "routine");
    }
  }

  /** In-memory read view for the xh_events_recent tool (since process start). */
  recent(limit = 20, card?: string, after?: string): XhEvent[] {
    this.safeIngest();
    let events = this.recentEvents;
    if (after) {
      const index = events.findIndex((e) => e.id === after);
      if (index >= 0) events = events.slice(index + 1);
    }
    if (card) events = events.filter((e) => e.data.scene_id === card);

    return events.slice(-Math.max(1, Math.min(limit, 100)));
  }

  health(): Record<string, unknown> {
    const active = Object.values(this.state.subscriptions).filter((s) => s.status === "active" && s.refreshBefore > this.now());

    return { journal: this.state.journal.status, offset: this.state.journal.offset, subscriptions: active.length,
      pending: this.state.outbox.filter((r) => r.status === "pending").length, lastError: this.lastError };
  }

  /** Read complete new lines. Position = inode + byte offset of the last complete line; a half line is never read. */
  ingestJournal(): number {
    let fd: number;
    try {
      fd = openSync(this.cfg.journal, "r");
    } catch (error) {
      if (errorCode(error) === "ENOENT") return 0;
      throw error;
    }
    let count = 0;
    try {
      const st = fstatSync(fd);
      if (!st.isFile()) throw new Error("journal is not a regular file");
      const pos = this.state.journal;
      const replaced = pos.status === "tracking" && (st.ino !== pos.inode || st.size < pos.offset
        || (pos.fingerprint !== null && this.fingerprint(fd, Math.min(pos.offset, FINGERPRINT_BYTES)) !== pos.fingerprint));
      if (pos.status !== "tracking" || replaced) {
        this.state.journal = { status: "tracking", inode: st.ino, offset: 0, fingerprint: null };
      }
      for (let i = 0; i < MAX_CHUNKS_PER_TICK; i += 1) {
        const offset = this.state.journal.offset;
        if (offset >= st.size) break;
        const buf = Buffer.alloc(Math.min(READ_CHUNK, st.size - offset));
        const n = readSync(fd, buf, 0, buf.length, offset);
        if (n <= 0) break;
        const lastNewline = buf.subarray(0, n).lastIndexOf(0x0a);
        if (lastNewline < 0) {
          // A line longer than one chunk is malformed: skip past it; its tail fails to parse and is dropped.
          if (n === READ_CHUNK) this.state.journal.offset += n;
          break;
        }
        for (const line of buf.subarray(0, lastNewline).toString("utf8").split("\n")) {
          let fresh = 0;
          const events = fromJournalLine(this.cfg.project, line);
          for (const event of events) fresh += this.publish(event);
          count += fresh;
          if (fresh && this.routine) this.routine.offer(routineRecord(line, events[0]!));
        }
        this.state.journal.offset += lastNewline + 1;
      }
      if (this.state.journal.fingerprint === null && this.state.journal.offset > 0) {
        this.state.journal.fingerprint = this.fingerprint(fd, Math.min(this.state.journal.offset, FINGERPRINT_BYTES));
      }
    } finally {
      closeSync(fd);
    }
    this.save();

    return count;
  }

  /** Queue an event for every matching live subscription. The envelope is frozen into the outbox row. */
  publish(event: XhEvent): number {
    if (this.seenSet.has(event.id)) return 0;
    this.seenSet.add(event.id);
    if (event.name === EVENT_DEFINITIONS[0]!.name) {
      this.recentEvents.push(event);
      if (this.recentEvents.length > RECENT_LIMIT) this.recentEvents.shift();
    }
    const body = envelope(event);
    const now = this.now();
    for (const sub of Object.values(this.state.subscriptions)) {
      if (sub.status !== "active" || sub.refreshBefore <= now || sub.name !== event.name) continue;
      if (!matches(sub.arguments, event.data)) continue;
      this.state.outbox.push({ id: `out_${randomBytes(8).toString("hex")}`, subscriptionId: sub.id, generation: sub.generation,
        eventId: event.id, body, attempts: 0, nextAt: now, status: "pending" });
    }

    return 1;
  }

  private backoff(attempts: number): number {
    return Math.min(this.cfg.backoffCapSec, this.cfg.backoffBaseSec * 2 ** (attempts - 1)) * 1000;
  }

  private activeSecrets(sub: Subscription): string[] {
    const now = this.now();

    return sub.secrets.filter((s) => s.retireAt === null || s.retireAt > now).map((s) => s.secret);
  }

  private live(sub: Subscription | undefined): boolean {
    return sub !== undefined && sub.status === "active" && sub.refreshBefore > this.now();
  }

  /** Each due row is delivered on its own deadline, concurrently, so one slow receiver never blocks the rest. */
  async deliverDue(limit = 20): Promise<number> {
    if (this.delivering) return 0;
    this.delivering = true;
    try {
      const now = this.now();
      const due = this.state.outbox.filter((r) => r.status === "pending" && r.nextAt <= now).slice(0, limit);
      await Promise.allSettled(due.map((row) => this.deliverOne(row)
        .catch(() => this.finish(row, "pending", row.attempts + 1, "delivery_error"))));
      this.state.outbox = this.state.outbox.filter((r) => r.status === "pending").concat(
        this.state.outbox.filter((r) => r.status !== "pending").slice(-200));
      if (due.length) this.save();

      return due.length;
    } finally {
      this.delivering = false;
    }
  }

  private finish(row: OutboxRow, status: OutboxRow["status"], attempts: number, reason?: string): void {
    row.attempts = attempts;
    row.reason = reason;
    if (status === "pending" && attempts >= this.cfg.maxAttempts) {
      row.status = "failed";
      row.reason = `max_attempts:${reason}`;

      return;
    }
    row.status = status;
    if (status === "pending") row.nextAt = this.now() + this.backoff(attempts);
  }

  private async deliverOne(row: OutboxRow): Promise<void> {
    const attempts = row.attempts + 1;
    const found = this.state.subscriptions[row.subscriptionId];
    if (!found || !this.live(found) || found.generation !== row.generation) {
      this.finish(row, "cancelled", row.attempts, found?.status === "active" ? "expired" : "subscription_inactive");

      return;
    }
    const sub = found;
    if (Buffer.byteLength(row.body) > MAX_ENVELOPE) {
      this.finish(row, "failed", attempts, "payload_too_large");

      return;
    }
    let status: number;
    try {
      const target = await pin(parseCallback(sub.url, this.cfg.allowedPorts), this.resolver);
      status = (await this.transport(target, webhookHeaders(this.activeSecrets(sub), row.eventId, row.body, sub.id, this.now()),
        row.body, this.cfg.timeoutMs)).status;
    } catch (error) {
      const reason = error instanceof GuardError ? error.reason : "delivery_error";
      this.finish(row, PERMANENT_GUARD_REASONS.has(reason) ? "failed" : "pending", attempts, reason);

      return;
    }
    if (status >= 200 && status < 300) this.finish(row, "delivered", attempts);
    else if (status === 410) {
      this.finish(row, "failed", attempts, "gone");
      sub.status = "gone";
      this.cancelPending(sub.id, "gone");
    } else if (status === 413) this.finish(row, "failed", attempts, "payload_too_large");
    else this.finish(row, "pending", attempts, status >= 300 && status < 400 ? "redirect" : "http_status");
  }

  private cancelPending(subId: string, reason: string, generation?: number): void {
    for (const row of this.state.outbox) {
      if (row.subscriptionId === subId && row.status === "pending" && (generation === undefined || row.generation === generation)) {
        row.status = "cancelled";
        row.reason = reason;
      }
    }
  }

  /** One-time challenge; the receiver must echo it with a 2xx response. */
  private async verifyCallback(subId: string, url: string, secret: string): Promise<void> {
    const challenge = randomBytes(32).toString("base64url");
    const body = JSON.stringify({ type: "verification", challenge });
    let res;
    try {
      const target = await pin(parseCallback(url, this.cfg.allowedPorts), this.resolver);
      res = await this.transport(target, webhookHeaders([secret], `ver_${randomBytes(12).toString("hex")}`, body, subId, this.now()),
        body, this.cfg.timeoutMs);
    } catch (error) {
      throw new RpcError(VERIFICATION_ERROR, "callback verification failed",
        { reason: error instanceof GuardError ? error.reason : "connect_error" });
    }
    if (res.status < 200 || res.status >= 300) {
      throw new RpcError(VERIFICATION_ERROR, "callback verification failed",
        { reason: res.status >= 300 && res.status < 400 ? "redirect" : "http_status" });
    }
    let echoed = res.body.trim();
    try {
      const parsed: unknown = JSON.parse(echoed);
      if (parsed && typeof parsed === "object" && "challenge" in parsed) echoed = String((parsed as { challenge: unknown }).challenge);
    } catch {
      // plain-text echo
    }
    const a = Buffer.from(echoed);
    const b = Buffer.from(challenge);
    if (a.length !== b.length || !timingSafeEqual(a, b)) {
      throw new RpcError(VERIFICATION_ERROR, "callback verification failed", { reason: "challenge_mismatch" });
    }
  }

  private parseArgs(value: unknown): EventArguments {
    try {
      return canonicalArguments(value ?? {}, this.cfg.project);
    } catch (error) {
      throw new RpcError(INVALID_PARAMS, error instanceof ValidationError ? error.message : "invalid arguments");
    }
  }

  async subscribe(principal: string, params: Record<string, unknown>): Promise<Record<string, unknown>> {
    const name = params.name;
    if (typeof name !== "string" || !EVENT_NAMES.has(name)) throw new RpcError(INVALID_PARAMS, "unknown event name");
    const args = this.parseArgs(params.arguments);
    const delivery = params.delivery as Record<string, unknown> | undefined;
    if (!delivery || typeof delivery !== "object" || delivery.mode !== "webhook") {
      throw new RpcError(INVALID_PARAMS, "delivery.mode must be webhook");
    }
    const { url, secret } = delivery;
    try {
      decodeSecret(secret);
    } catch (error) {
      throw new RpcError(INVALID_PARAMS, error instanceof SecretError ? error.message : "invalid secret");
    }
    try {
      parseCallback(url, this.cfg.allowedPorts);
    } catch (error) {
      throw new RpcError(VERIFICATION_ERROR, "callback verification failed",
        { reason: error instanceof GuardError ? error.reason : "invalid_url" });
    }
    let ttlSec = this.cfg.subscriptionTtlSec;
    const ttlMs = params.ttlMs;
    if (ttlMs !== undefined && ttlMs !== null) {
      if (typeof ttlMs !== "number" || !Number.isFinite(ttlMs) || ttlMs < 60_000) {
        throw new RpcError(INVALID_PARAMS, "ttlMs must be at least 60000");
      }
      ttlSec = Math.min(ttlSec, Math.floor(ttlMs / 1000));
    }
    // Lines already written before this subscription are history for it (replay:false).
    this.ingestJournal();
    const id = subscriptionId(principal, url as string, name, args);
    const existing = this.state.subscriptions[id];
    const alive = existing !== undefined && this.live(existing);
    const known = alive && this.activeSecrets(existing!).includes(secret as string);
    if (!known) await this.verifyCallback(id, url as string, secret as string);
    const now = this.now();
    let secrets: SecretEntry[];
    let generation: number;
    if (alive && existing) {
      generation = existing.generation;
      secrets = known ? existing.secrets.filter((s) => s.retireAt === null || s.retireAt > now)
        // Rotation: the new key is current; the previous current key retires one window from now.
        : [{ secret: secret as string, retireAt: null },
          ...existing.secrets.filter((s) => s.retireAt === null).map((s) => ({ secret: s.secret, retireAt: now + this.cfg.rotationWindowSec * 1000 }))];
    } else {
      // New, expired, gone or unsubscribed: a fresh generation with only the key just verified.
      generation = (existing?.generation ?? 0) + 1;
      secrets = [{ secret: secret as string, retireAt: null }];
      if (existing) this.cancelPending(id, "superseded");
    }
    this.state.subscriptions[id] = { id, generation, principal, name, arguments: args, url: url as string, secrets,
      refreshBefore: now + ttlSec * 1000, status: "active" };
    this.save();

    return { id, refreshBefore: new Date(now + ttlSec * 1000).toISOString(), cursor: null,
      truncated: params.cursor !== undefined && params.cursor !== null };
  }

  /** Unsubscribe needs the subscription's current delivery secret as proof of ownership. */
  unsubscribe(principal: string, params: Record<string, unknown>): Record<string, unknown> {
    const delivery = (params.delivery && typeof params.delivery === "object" ? params.delivery : {}) as Record<string, unknown>;
    let id = typeof params.id === "string" ? params.id : undefined;
    const byId = id !== undefined;
    if (!id) {
      const name = params.name;
      if (typeof name !== "string" || !EVENT_NAMES.has(name) || typeof delivery.url !== "string") {
        throw new RpcError(INVALID_PARAMS, "unsubscribe requires name, arguments and delivery.url");
      }
      id = subscriptionId(principal, delivery.url, name, this.parseArgs(params.arguments));
    }
    const sub = this.state.subscriptions[id];
    if (!sub || sub.principal !== principal || sub.status !== "active") {
      if (byId) throw new RpcError(NOT_FOUND, "subscription not found");

      return {};
    }
    if (typeof delivery.secret !== "string" || !this.activeSecrets(sub).includes(delivery.secret)) {
      throw new RpcError(FORBIDDEN, "current delivery secret required");
    }
    sub.status = "unsubscribed";
    this.cancelPending(sub.id, "unsubscribed");
    this.save();

    return {};
  }

  /**
   * JSON-RPC methods owned here. undefined = not ours (pass to DevSpace); null = a notification
   * (no id): nothing is executed and nothing is returned.
   */
  async handleRpc(principal: string | undefined, body: unknown): Promise<Record<string, unknown> | null | undefined> {
    if (!body || typeof body !== "object" || Array.isArray(body)) return undefined;
    const msg = body as Record<string, unknown>;
    const method = msg.method;
    if (method !== "events/list" && method !== "events/subscribe" && method !== "events/unsubscribe") return undefined;
    if (!("id" in msg)) return null;
    const id = typeof msg.id === "string" || typeof msg.id === "number" ? msg.id : null;
    const fail = (code: number, message: string, data?: Record<string, unknown>) =>
      ({ jsonrpc: "2.0", id, error: data ? { code, message, data } : { code, message } });
    if (msg.jsonrpc !== "2.0" || id === null) return fail(INVALID_REQUEST, "invalid JSON-RPC request");
    if (msg.params !== undefined && (msg.params === null || typeof msg.params !== "object" || Array.isArray(msg.params))) {
      return fail(INVALID_PARAMS, "params must be an object");
    }
    const params = (msg.params ?? {}) as Record<string, unknown>;
    try {
      if (method === "events/list") return { jsonrpc: "2.0", id, result: { events: EVENT_DEFINITIONS } };
      if (!principal) throw new RpcError(FORBIDDEN, "principal cannot subscribe");
      const result = method === "events/subscribe" ? await this.subscribe(principal, params) : this.unsubscribe(principal, params);

      return { jsonrpc: "2.0", id, result };
    } catch (error) {
      if (error instanceof RpcError) return fail(error.code, error.message, error.data);
      this.note(error, "rpc");

      return fail(INTERNAL, "Internal error");
    }
  }
}
