// [xh] CAO-style MCP Events inside DevSpace: events/list, events/subscribe, events/unsubscribe,
// signed webhook delivery, fed by the agent-events.jsonl journal (ai-rd-system S-372).
// Disabled unless XH_EVENTS_JOURNAL is set. Events are low-trust signals, never acceptance.
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { existsSync, mkdirSync, openSync, readFileSync, readSync, closeSync, renameSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import {
  EVENT_DEFINITIONS, EVENT_NAMES, ValidationError, canonicalArguments, envelope, fromJournalLine, matches,
  type EventArguments, type XhEvent,
} from "./events.js";
import { GuardError, httpsTransport, parseCallback, pin, systemResolver, type Resolver, type Transport } from "./netguard.js";
import { SecretError, decodeSecret, webhookHeaders } from "./signing.js";

export const VERIFICATION_ERROR = -32015;
const INVALID_PARAMS = -32602;
const FORBIDDEN = -32003;
const NOT_FOUND = -32004;
const PERMANENT_GUARD_REASONS = new Set(["invalid_url", "blocked_port", "ip_literal"]);
const MAX_READ = 1024 * 1024;
const RECENT_LIMIT = 500;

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
}

export function configFromEnv(env: NodeJS.ProcessEnv = process.env): XhConfig | undefined {
  const journal = env.XH_EVENTS_JOURNAL;

  if (!journal) return undefined;

  return {
    journal,
    project: env.XH_EVENTS_PROJECT || "jeecgbootXH",
    statePath: env.XH_EVENTS_STATE || join(homedir(), ".devspace", "xh-events-state.json"),
    allowedPorts: new Set((env.XH_EVENTS_ALLOWED_PORTS || "443").split(",").map(Number).filter(Number.isInteger)),
    subscriptionTtlSec: Number(env.XH_EVENTS_SUBSCRIPTION_TTL_SECONDS || 24 * 3600),
    rotationWindowSec: 600,
    maxAttempts: Number(env.XH_EVENTS_MAX_ATTEMPTS || 8),
    backoffBaseSec: 5,
    backoffCapSec: 3600,
    timeoutMs: 10_000,
    pollMs: 2_000,
  };
}

interface Subscription {
  id: string;
  principal: string;
  name: string;
  arguments: EventArguments;
  url: string;
  secrets: { secret: string; addedAt: number }[];
  refreshBefore: number;
  status: "active" | "gone" | "unsubscribed";
}

interface OutboxRow {
  id: string;
  subscriptionId: string;
  eventId: string;
  attempts: number;
  nextAt: number;
  status: "pending" | "delivered" | "failed" | "cancelled";
  reason?: string;
}

interface State {
  inode: number | null;
  offset: number | null;
  subscriptions: Record<string, Subscription>;
  outbox: OutboxRow[];
  recent: XhEvent[];
}

export class RpcError extends Error {
  constructor(readonly code: number, message: string, readonly data?: Record<string, unknown>) {
    super(message);
  }
}

export function subscriptionId(principal: string, url: string, name: string, args: EventArguments): string {
  const key = JSON.stringify([principal, url, name, args]);

  return `sub_${createHash("sha256").update(key).digest("hex").slice(0, 32)}`;
}

export class XhEventService {
  private state: State;
  private partial = "";
  private timer: NodeJS.Timeout | undefined;
  private busy = false;

  constructor(
    readonly cfg: XhConfig,
    private readonly transport: Transport = httpsTransport,
    private readonly resolver: Resolver = systemResolver,
    private readonly now: () => number = Date.now,
  ) {
    this.state = this.load();
  }

  private load(): State {
    try {
      const parsed = JSON.parse(readFileSync(this.cfg.statePath, "utf8")) as State;

      return { inode: parsed.inode ?? null, offset: parsed.offset ?? null, subscriptions: parsed.subscriptions ?? {},
        outbox: parsed.outbox ?? [], recent: parsed.recent ?? [] };
    } catch {
      return { inode: null, offset: null, subscriptions: {}, outbox: [], recent: [] };
    }
  }

  private save(): void {
    mkdirSync(dirname(this.cfg.statePath), { recursive: true, mode: 0o700 });
    const tmp = `${this.cfg.statePath}.${process.pid}.tmp`;
    writeFileSync(tmp, JSON.stringify(this.state), { mode: 0o600 });
    renameSync(tmp, this.cfg.statePath);
  }

  start(): void {
    if (this.timer) return;
    this.timer = setInterval(() => void this.tick(), this.cfg.pollMs);
    this.timer.unref();
  }

  stop(): void {
    if (this.timer) clearInterval(this.timer);
    this.timer = undefined;
  }

  async tick(): Promise<void> {
    if (this.busy) return;
    this.busy = true;

    try {
      this.ingestJournal();
      await this.deliverDue();
    } finally {
      this.busy = false;
    }
  }

  /** Read new journal lines. First run starts at the current end: no replay of history. */
  ingestJournal(): number {
    if (!existsSync(this.cfg.journal)) return 0;
    const { size, ino } = statSync(this.cfg.journal);

    // Journal replaced (new inode) or truncated: read the new file from the start.
    if (this.state.offset !== null && (ino !== this.state.inode || size < this.state.offset)) {
      this.state.offset = 0;
      this.state.inode = ino;
      this.partial = "";
    }

    if (this.state.offset === null) {
      this.state.offset = size;
      this.state.inode = ino;
      this.save();

      return 0;
    }

    if (size === this.state.offset) return 0;
    const length = Math.min(size - this.state.offset, MAX_READ);
    const buf = Buffer.alloc(length);
    const fd = openSync(this.cfg.journal, "r");

    try {
      readSync(fd, buf, 0, length, this.state.offset);
    } finally {
      closeSync(fd);
    }

    this.state.offset += length;
    const lines = (this.partial + buf.toString("utf8")).split("\n");
    this.partial = lines.pop() ?? "";
    let count = 0;

    for (const line of lines) {
      for (const event of fromJournalLine(this.cfg.project, line)) {
        this.publish(event);
        count += 1;
      }
    }

    this.save();

    return count;
  }

  publish(event: XhEvent): void {
    if (this.state.recent.some((e) => e.id === event.id)) return;
    this.state.recent.push(event);

    if (this.state.recent.length > RECENT_LIMIT) this.state.recent.splice(0, this.state.recent.length - RECENT_LIMIT);
    const now = this.now();

    for (const sub of Object.values(this.state.subscriptions)) {
      if (sub.status !== "active" || sub.refreshBefore <= now || sub.name !== event.name) continue;

      if (!matches(sub.arguments, event.data)) continue;
      this.state.outbox.push({ id: `out_${randomBytes(8).toString("hex")}`, subscriptionId: sub.id,
        eventId: event.id, attempts: 0, nextAt: now, status: "pending" });
    }
  }

  recent(limit = 20, card?: string, after?: string): XhEvent[] {
    let events = this.state.recent.filter((e) => e.name === EVENT_DEFINITIONS[0]!.name);

    if (after) {
      const index = events.findIndex((e) => e.id === after);

      if (index >= 0) events = events.slice(index + 1);
    }

    if (card) events = events.filter((e) => e.data.scene_id === card);

    return events.slice(-Math.max(1, Math.min(limit, 100)));
  }

  private backoff(attempts: number): number {
    return Math.min(this.cfg.backoffCapSec, this.cfg.backoffBaseSec * 2 ** (attempts - 1)) * 1000;
  }

  private activeSecrets(sub: Subscription): string[] {
    const cutoff = this.now() - this.cfg.rotationWindowSec * 1000;

    return sub.secrets.filter((s, i) => i === 0 || s.addedAt >= cutoff).map((s) => s.secret);
  }

  async deliverDue(limit = 20): Promise<number> {
    const now = this.now();
    const due = this.state.outbox.filter((r) => r.status === "pending" && r.nextAt <= now).slice(0, limit);

    for (const row of due) {
      await this.deliverOne(row).catch(() => this.finish(row, "pending", row.attempts + 1, "delivery_error"));
    }

    // Keep finished rows briefly for the subscriptions tool, then drop them.
    this.state.outbox = this.state.outbox.filter((r) => r.status === "pending").concat(
      this.state.outbox.filter((r) => r.status !== "pending").slice(-200));

    if (due.length) this.save();

    return due.length;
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
    const sub = this.state.subscriptions[row.subscriptionId];

    if (!sub || sub.status !== "active" || sub.refreshBefore <= this.now()) {
      this.finish(row, "cancelled", row.attempts, sub?.status === "active" ? "expired" : "subscription_inactive");

      return;
    }

    const event = this.state.recent.find((e) => e.id === row.eventId);

    if (!event) {
      this.finish(row, "cancelled", row.attempts, "event_evicted");

      return;
    }

    const body = envelope(event);
    let status: number;

    try {
      const target = await pin(parseCallback(sub.url, this.cfg.allowedPorts), this.resolver);
      status = (await this.transport(target, webhookHeaders(this.activeSecrets(sub), event.id, body, sub.id, this.now()), body,
        this.cfg.timeoutMs)).status;
    } catch (error) {
      const reason = error instanceof GuardError ? error.reason : "delivery_error";
      this.finish(row, PERMANENT_GUARD_REASONS.has(reason) ? "failed" : "pending", attempts, reason);

      return;
    }

    if (status >= 200 && status < 300) this.finish(row, "delivered", attempts);
    else if (status === 410) {
      this.finish(row, "failed", attempts, "gone");
      sub.status = "gone";
    } else if (status === 413) this.finish(row, "failed", attempts, "payload_too_large");
    else this.finish(row, "pending", attempts, status >= 300 && status < 400 ? "redirect" : "http_status");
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

      if (parsed && typeof parsed === "object" && "challenge" in parsed) echoed = String(parsed.challenge);
    } catch {
      // plain-text echo
    }

    const a = Buffer.from(echoed);
    const b = Buffer.from(challenge);

    if (a.length !== b.length || !timingSafeEqual(a, b)) {
      throw new RpcError(VERIFICATION_ERROR, "callback verification failed", { reason: "challenge_mismatch" });
    }
  }

  async subscribe(principal: string, params: Record<string, unknown>): Promise<Record<string, unknown>> {
    const name = params.name;

    if (typeof name !== "string" || !EVENT_NAMES.has(name)) throw new RpcError(INVALID_PARAMS, "unknown event name");
    let args: EventArguments;

    try {
      args = canonicalArguments(params.arguments ?? {}, this.cfg.project);
    } catch (error) {
      throw new RpcError(INVALID_PARAMS, error instanceof ValidationError ? error.message : "invalid arguments");
    }

    const delivery = params.delivery as Record<string, unknown> | undefined;

    if (!delivery || typeof delivery !== "object" || delivery.mode !== "webhook") {
      throw new RpcError(INVALID_PARAMS, "delivery.mode must be webhook");
    }

    const url = delivery.url;
    const secret = delivery.secret;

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

    const ttlMs = params.ttlMs;
    let ttlSec = this.cfg.subscriptionTtlSec;

    if (ttlMs !== undefined && ttlMs !== null) {
      if (typeof ttlMs !== "number" || !Number.isFinite(ttlMs) || ttlMs < 60_000) {
        throw new RpcError(INVALID_PARAMS, "ttlMs must be at least 60000");
      }

      ttlSec = Math.min(ttlSec, Math.floor(ttlMs / 1000));
    }

    const id = subscriptionId(principal, url as string, name, args);
    const existing = this.state.subscriptions[id];
    const known = existing?.status === "active" && this.activeSecrets(existing).includes(secret as string);

    if (!known) await this.verifyCallback(id, url as string, secret as string);
    const now = this.now();

    const secrets = existing?.status === "active" && !known
      ? [{ secret: secret as string, addedAt: now }, ...existing.secrets.slice(0, 1)]
      : existing?.secrets ?? [{ secret: secret as string, addedAt: now }];

    this.state.subscriptions[id] = { id, principal, name, arguments: args, url: url as string, secrets,
      refreshBefore: now + ttlSec * 1000, status: "active" };
    this.save();

    return { id, refreshBefore: new Date(now + ttlSec * 1000).toISOString(), cursor: null,
      truncated: params.cursor !== undefined && params.cursor !== null };
  }

  unsubscribe(principal: string, params: Record<string, unknown>): Record<string, unknown> {
    let id = typeof params.id === "string" ? params.id : undefined;

    if (!id) {
      const name = params.name;
      const delivery = params.delivery as Record<string, unknown> | undefined;

      if (typeof name !== "string" || !EVENT_NAMES.has(name) || !delivery || typeof delivery.url !== "string") {
        throw new RpcError(INVALID_PARAMS, "unsubscribe requires name, arguments and delivery.url");
      }

      let args: EventArguments;

      try {
        args = canonicalArguments(params.arguments ?? {}, this.cfg.project);
      } catch (error) {
        throw new RpcError(INVALID_PARAMS, error instanceof ValidationError ? error.message : "invalid arguments");
      }

      id = subscriptionId(principal, delivery.url, name, args);

      if (!this.state.subscriptions[id]) return {};
    }

    const sub = this.state.subscriptions[id];

    if (!sub || sub.principal !== principal) throw new RpcError(NOT_FOUND, "subscription not found");
    sub.status = "unsubscribed";
    this.save();

    return {};
  }

  subscriptions(principal: string): Record<string, unknown>[] {
    return Object.values(this.state.subscriptions).filter((s) => s.principal === principal).map((s) => ({
      id: s.id, name: s.name, arguments: s.arguments, status: s.status,
      refreshBefore: new Date(s.refreshBefore).toISOString(),
      deliveries: this.state.outbox.filter((r) => r.subscriptionId === s.id).slice(-5)
        .map((r) => ({ eventId: r.eventId, status: r.status, attempts: r.attempts, reason: r.reason ?? null })),
    }));
  }

  /** JSON-RPC methods this extension owns; undefined means "not ours, let the SDK handle it". */
  async handleRpc(principal: string | undefined, body: unknown): Promise<Record<string, unknown> | undefined> {
    if (!body || typeof body !== "object" || Array.isArray(body)) return undefined;
    const msg = body as Record<string, unknown>;
    const method = msg.method;

    if (method !== "events/list" && method !== "events/subscribe" && method !== "events/unsubscribe") return undefined;
    const id = typeof msg.id === "string" || typeof msg.id === "number" ? msg.id : null;
    const params = (msg.params && typeof msg.params === "object" ? msg.params : {}) as Record<string, unknown>;

    try {
      if (method !== "events/list" && !principal) throw new RpcError(FORBIDDEN, "principal cannot subscribe");

      const result = method === "events/list" ? { events: EVENT_DEFINITIONS }
        : method === "events/subscribe" ? await this.subscribe(principal!, params)
          : this.unsubscribe(principal!, params);

      return { jsonrpc: "2.0", id, result };
    } catch (error) {
      if (error instanceof RpcError) {
        return { jsonrpc: "2.0", id, error: { code: error.code, message: error.message,
          ...(error.data ? { data: error.data } : {}) } };
      }

      return { jsonrpc: "2.0", id, error: { code: -32603, message: "Internal error" } };
    }
  }
}
