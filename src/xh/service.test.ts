import assert from "node:assert/strict";
import { appendFileSync, mkdtempSync, renameSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { EVENT_ATTENTION, EVENT_STATE_CHANGED, fromJournalLine, inferKind, redact, taskId } from "./events.js";
import { GuardError, isPublicAddress, parseCallback, type Target } from "./netguard.js";
import { StateError, XhEventService, type XhConfig } from "./service.js";
import { verify } from "./signing.js";

const SECRET = `whsec_${Buffer.alloc(32, 7).toString("base64")}`;
const SECRET2 = `whsec_${Buffer.alloc(32, 9).toString("base64")}`;
const T0 = Date.parse("2026-12-06T01:00:00Z");
const line = (o: Record<string, unknown>) => `${JSON.stringify({ v: 1, at: "2026-12-06T01:00:00Z", source: "codex", ...o })}\n`;

test("journal v1 lines map to whitelisted events; kind is authoritative", () => {
  const done = fromJournalLine("p", line({ id: "a1", kind: "done", card: "S-372", name: "codex-builder-S-372-w1", status: "exit=0" }));
  assert.equal(done.length, 1);
  assert.equal(done[0]!.name, EVENT_STATE_CHANGED);
  assert.deepEqual({ ...done[0]!.data }, {
    project: "p", scene_id: "S-372", writer_role: "codex", terminal_id: "codex-builder-S-372-w1", source_status: "completed",
    candidate_sha: null, event_type: "task_terminal", occurred_at: "2026-12-06T01:00:00.000Z", requires_recheck: true,
    kind: "done", excerpt: null,
  });
  const quota = fromJournalLine("p", line({ id: "a2", kind: "quota", status: "exit=0 wrapper=2", detail: "agent words" }));
  assert.deepEqual(quota.map((e) => e.name), [EVENT_STATE_CHANGED, EVENT_ATTENTION]);
  assert.equal(quota[0]!.data.source_status, "quota", "exit=0 never turns an abnormal kind into completed");
  assert.equal(quota[0]!.data.excerpt, null, "only watchdog notes are forwarded");
  const stuck = fromJournalLine("p", line({ id: "a5", source: "watchdog", kind: "stuck", status: "session-gone", detail: "no output 10 min token=abc123" }));
  assert.equal(stuck[0]!.data.excerpt, "no output 10 min [REDACTED]");
  assert.equal(fromJournalLine("p", line({ id: "a3", kind: "needs-input" }))[0]!.data.source_status, "needs_input", "kind without status");
  for (const kind of ["started", "heartbeat"]) assert.deepEqual(fromJournalLine("p", line({ id: "x", kind, status: "ok" })), []);
  assert.deepEqual(fromJournalLine("p", "not json"), []);
  assert.deepEqual(fromJournalLine("p", line({ id: "a4" })), []);
});

test("task ids are stable and collision-free", () => {
  const a = taskId(`${"x".repeat(70)}a`);
  const b = taskId(`${"x".repeat(70)}b`);
  assert.notEqual(a, b);
  assert.ok(a!.length <= 64 && b!.length <= 64);
  assert.equal(taskId("codex-deploy-S-1-r1"), "codex-deploy-S-1-r1");
});

test("kind inference for pre-v1 lines", () => {
  assert.equal(inferKind(undefined, "exit=0"), "done");
  assert.equal(inferKind(undefined, "turn-ended"), "done");
  assert.equal(inferKind(undefined, "exit=2"), "failed");
  assert.equal(inferKind(undefined, "session-gone"), "stuck");
  assert.equal(inferKind(undefined, "429 rate limit"), "quota");
  assert.equal(inferKind("bogus", "crash"), "error");
});

test("redaction follows the writer's rules on the whole field", () => {
  const out = redact('{"password": "a b c"} DB_PASSWORD="q w" https://u:p@h/x Bearer abcdefghijk ghp_ABCDEFGHIJKLMNOPQRSTU sk-ABCDEFGHIJKLMNOPQRS')!;
  for (const leak of ["a b c", "q w", "u:p@", "abcdefghijk", "ghp_ABC", "sk-ABC"]) assert.ok(!out.includes(leak), `${leak} in ${out}`);
  assert.match(redact("x\nAuthorization: Basic Zm9vOmJhcg==\ny")!, /^x \[REDACTED\] y$/);
  assert.ok(redact(`${"x".repeat(700)} ok`)!.length <= 600);
  assert.equal(redact("  "), null);
});

test("callback guard: IPv4 blocklist, IPv6 global-unicast allowlist", () => {
  for (const ip of ["8.8.8.8", "2606:4700::1111", "::ffff:8.8.8.8"]) assert.equal(isPublicAddress(ip), true, ip);
  for (const ip of ["10.1.2.3", "127.0.0.1", "169.254.1.1", "100.64.0.1", "::1", "fc00::1", "::ffff:10.0.0.1", "::ffff:a00:1",
    "64:ff9b:1::1", "100::1", "3fff::1", "2001:db8::1", "2002::1", "fe80::1", "ff02::1"]) {
    assert.equal(isPublicAddress(ip), false, ip);
  }
  const ports = new Set([443]);
  assert.equal(parseCallback("https://hooks.example.com/x?y=1", ports).host, "hooks.example.com");
  for (const bad of ["http://a.example.com/", "https://u:p@a.example.com/", "https://a.example.com:8443/", "https://10.0.0.1/"]) {
    assert.throws(() => parseCallback(bad, ports), GuardError, bad);
  }
});

type Sent = { target: Target; headers: Record<string, string>; body: string };

function setup(opts: { journal?: string | null; dir?: string } = {}) {
  const dir = opts.dir ?? mkdtempSync(join(tmpdir(), "xh-events-"));
  const journal = join(dir, "agent-events.jsonl");
  if (opts.journal !== null && opts.dir === undefined) writeFileSync(journal, opts.journal ?? line({ id: "old", kind: "done", status: "exit=0" }));
  const cfg: XhConfig = {
    journal, project: "jeecgbootXH", statePath: join(dir, "state.json"), allowedPorts: new Set([443]),
    subscriptionTtlSec: 3600, rotationWindowSec: 600, maxAttempts: 3, backoffBaseSec: 5, backoffCapSec: 60,
    timeoutMs: 1000, pollMs: 1000,
  };
  const sent: Sent[] = [];
  let status = 200;
  let hang: ((url: string) => boolean) | null = null;
  const transport = async (target: Target, headers: Record<string, string>, body: string) => {
    sent.push({ target, headers, body });
    const parsed = JSON.parse(body) as { type?: string; challenge?: string };
    if (parsed.type === "verification") return { status: 200, body: JSON.stringify({ challenge: parsed.challenge }) };
    if (hang?.(target.url.href)) await new Promise((r) => setTimeout(r, 50));

    return { status, body: "" };
  };
  let now = T0;
  const make = () => new XhEventService(cfg, transport, async () => ["93.184.216.34"], () => now);
  const svc = make();

  return { dir, journal, cfg, svc, sent, make, setStatus: (s: number) => { status = s; }, advance: (ms: number) => { now += ms; },
    setHang: (f: (url: string) => boolean) => { hang = f; } };
}

const subscribeBody = (o: { sceneIds?: string[]; secret?: string; url?: string; name?: string } = {}) => ({
  jsonrpc: "2.0", id: 1, method: "events/subscribe",
  params: { name: o.name ?? EVENT_STATE_CHANGED, arguments: { project: "jeecgbootXH", ...(o.sceneIds ? { scene_ids: o.sceneIds } : {}) },
    delivery: { mode: "webhook", url: o.url ?? "https://hooks.example.com/cb", secret: o.secret ?? SECRET } },
});
const unsubscribeBody = (secret?: string) => ({ jsonrpc: "2.0", id: 2, method: "events/unsubscribe",
  params: { name: EVENT_STATE_CHANGED, arguments: { project: "jeecgbootXH" }, delivery: { url: "https://hooks.example.com/cb", secret } } });

test("subscribe verifies the callback, then delivers signed events written after it", async () => {
  const t = setup();
  appendFileSync(t.journal, line({ id: "before", kind: "done", card: "S-372", status: "exit=0" }));
  const res = await t.svc.handleRpc("owner", subscribeBody({ sceneIds: ["S-372"] }));
  assert.ok(res && "result" in res, JSON.stringify(res));
  assert.match(t.sent[0]!.body, /"type":"verification"/);
  appendFileSync(t.journal, line({ id: "n1", kind: "done", card: "S-372", status: "exit=0" }));
  appendFileSync(t.journal, line({ id: "n2", kind: "done", card: "S-999", status: "exit=0" }));
  appendFileSync(t.journal, '{"v":1,"id":"half"');
  t.svc.ingestJournal();
  assert.equal(await t.svc.deliverDue(), 1, "only n1: 'before' was history at subscribe time, S-999 filtered");
  const delivered = t.sent[1]!;
  assert.equal(delivered.target.ip, "93.184.216.34");
  assert.equal(verify(SECRET, delivered.headers, delivered.body, T0), true);
  assert.equal((JSON.parse(delivered.body) as { eventId: string }).eventId, "evt_n1");
});

test("a half line survives a restart and is read once completed", async () => {
  const t = setup();
  await t.svc.handleRpc("owner", subscribeBody());
  appendFileSync(t.journal, '{"v":1,"id":"h1","kind":"done",');
  t.svc.ingestJournal();
  const again = t.make();
  appendFileSync(t.journal, '"at":"2026-12-06T01:00:00Z","status":"exit=0"}\n');
  again.ingestJournal();
  assert.equal(await again.deliverDue(), 1);
  assert.equal((JSON.parse(t.sent.at(-1)!.body) as { eventId: string }).eventId, "evt_h1");
});

test("a journal created after start is read from its first line", async () => {
  const t = setup({ journal: null });
  await t.svc.handleRpc("owner", subscribeBody());
  writeFileSync(t.journal, line({ id: "first", kind: "failed", status: "exit=1" }));
  t.svc.ingestJournal();
  assert.equal(await t.svc.deliverDue(), 1);
});

test("queued bodies are frozen: a long backlog is not evicted", async () => {
  const t = setup();
  await t.svc.handleRpc("owner", subscribeBody());
  for (let i = 0; i < 600; i += 1) appendFileSync(t.journal, line({ id: `b${i}`, kind: "done", status: "exit=0" }));
  t.svc.ingestJournal();
  let total = 0;
  for (let i = 0; i < 40; i += 1) total += await t.svc.deliverDue();
  assert.equal(total, 600);
  assert.equal(t.svc.health().pending, 0);
});

test("re-subscribe with the same key skips verification; unsubscribe needs the current key", async () => {
  const t = setup();
  await t.svc.handleRpc("owner", subscribeBody());
  await t.svc.handleRpc("owner", subscribeBody());
  assert.equal(t.sent.length, 1);
  const noProof = await t.svc.handleRpc("owner", unsubscribeBody());
  assert.equal((noProof!.error as { code: number }).code, -32003);
  assert.deepEqual(await t.svc.handleRpc("owner", unsubscribeBody(SECRET)), { jsonrpc: "2.0", id: 2, result: {} });
  appendFileSync(t.journal, line({ id: "n3", kind: "done", status: "exit=0" }));
  t.svc.ingestJournal();
  assert.equal(await t.svc.deliverDue(), 0);
});

test("re-subscribing after unsubscribe with a new key signs with the new key only", async () => {
  const t = setup();
  await t.svc.handleRpc("owner", subscribeBody());
  await t.svc.handleRpc("owner", unsubscribeBody(SECRET));
  await t.svc.handleRpc("owner", subscribeBody({ secret: SECRET2 }));
  appendFileSync(t.journal, line({ id: "k1", kind: "done", status: "exit=0" }));
  t.svc.ingestJournal();
  await t.svc.deliverDue();
  const d = t.sent.at(-1)!;
  assert.equal(verify(SECRET2, d.headers, d.body, T0), true);
  assert.equal(d.headers["webhook-signature"]!.split(" ").length, 1);
});

test("key rotation keeps the old key for one window from the rotation, not from its creation", async () => {
  const t = setup();
  await t.svc.handleRpc("owner", subscribeBody());
  t.advance(30 * 60_000);
  await t.svc.handleRpc("owner", subscribeBody({ secret: SECRET2 }));
  appendFileSync(t.journal, line({ id: "r1", kind: "done", status: "exit=0" }));
  t.svc.ingestJournal();
  await t.svc.deliverDue();
  const d = t.sent.at(-1)!;
  const now = T0 + 30 * 60_000;
  assert.equal(verify(SECRET, d.headers, d.body, now), true, "old key still signs inside the window");
  assert.equal(verify(SECRET2, d.headers, d.body, now), true);
});

test("410 marks the subscription gone; 5xx retries with backoff", async () => {
  const t = setup();
  await t.svc.handleRpc("owner", subscribeBody());
  t.setStatus(503);
  appendFileSync(t.journal, line({ id: "r1", kind: "failed", status: "exit=1" }));
  t.svc.ingestJournal();
  assert.equal(await t.svc.deliverDue(), 1);
  assert.equal(await t.svc.deliverDue(), 0, "backoff holds the retry");
  t.advance(6000);
  t.setStatus(410);
  assert.equal(await t.svc.deliverDue(), 1);
  appendFileSync(t.journal, line({ id: "r2", kind: "done", status: "exit=0" }));
  t.svc.ingestJournal();
  assert.equal(await t.svc.deliverDue(), 0, "gone subscription gets nothing");
});

test("one slow receiver does not hold back another", async () => {
  const t = setup();
  await t.svc.handleRpc("owner", subscribeBody({ url: "https://slow.example.com/cb" }));
  await t.svc.handleRpc("owner", subscribeBody({ url: "https://fast.example.com/cb" }));
  t.setHang((u) => u.includes("slow"));
  appendFileSync(t.journal, line({ id: "c1", kind: "done", status: "exit=0" }));
  t.svc.ingestJournal();
  const started = Date.now();
  assert.equal(await t.svc.deliverDue(), 2);
  assert.ok(Date.now() - started < 1000);
});

test("journal replaced or truncated-and-regrown is read from the start", async () => {
  const t = setup();
  t.svc.ingestJournal();
  const fresh = join(t.dir, "new.jsonl");
  writeFileSync(fresh, line({ id: "z1", kind: "stuck", status: "session-gone" }));
  renameSync(fresh, t.journal);
  assert.equal(t.svc.ingestJournal(), 2, "stuck: state_changed + attention_needed");
  writeFileSync(t.journal, line({ id: "z2-longer-first-line-to-differ", kind: "done", status: "exit=0" }) + line({ id: "z3", kind: "done", status: "exit=0" }));
  assert.equal(t.svc.ingestJournal(), 2, "same inode, rewritten head: fingerprint mismatch");
});

test("an unreadable state file is never overwritten", () => {
  const t = setup();
  writeFileSync(t.cfg.statePath, "{broken");
  assert.throws(() => t.make(), StateError);
});

test("rpc surface: list, envelope checks, notifications, anonymous subscribe, bad params", async () => {
  const t = setup();
  const list = await t.svc.handleRpc(undefined, { jsonrpc: "2.0", id: 1, method: "events/list" });
  assert.equal((list!.result as { events: unknown[] }).events.length, 2);
  assert.equal(await t.svc.handleRpc("owner", { jsonrpc: "2.0", id: 1, method: "tools/list" }), undefined);
  assert.equal(await t.svc.handleRpc("owner", { jsonrpc: "2.0", method: "events/subscribe", params: subscribeBody().params }), null);
  assert.equal(t.sent.length, 0, "a notification has no side effects");
  const wrongVersion = await t.svc.handleRpc("owner", { ...subscribeBody(), jsonrpc: "1.0" });
  assert.equal((wrongVersion!.error as { code: number }).code, -32600);
  const anon = await t.svc.handleRpc(undefined, subscribeBody());
  assert.equal((anon!.error as { code: number }).code, -32003);
  const bad = await t.svc.handleRpc("owner", { ...subscribeBody(), params: { ...subscribeBody().params, arguments: { project: "other" } } });
  assert.equal((bad!.error as { code: number }).code, -32602);
  const http = await t.svc.handleRpc("owner", subscribeBody({ url: "http://hooks.example.com/cb" }));
  assert.equal((http!.error as { code: number }).code, -32015);
});
