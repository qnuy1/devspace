import assert from "node:assert/strict";
import { appendFileSync, mkdtempSync, renameSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { EVENT_ATTENTION, EVENT_STATE_CHANGED, fromJournalLine, inferKind, redact } from "./events.js";
import { GuardError, isPublicAddress, parseCallback, type Target } from "./netguard.js";
import { XhEventService, type XhConfig } from "./service.js";
import { verify } from "./signing.js";

const SECRET = `whsec_${Buffer.alloc(32, 7).toString("base64")}`;
const line = (o: Record<string, unknown>) => `${JSON.stringify({ v: 1, at: "2026-12-06T01:00:00Z", source: "codex", ...o })}\n`;

test("journal v1 lines map to whitelisted events", () => {
  const done = fromJournalLine("p", line({ id: "a1", kind: "done", card: "S-372", name: "w1 codex", status: "exit=0" }));
  assert.equal(done.length, 1);
  assert.equal(done[0]!.name, EVENT_STATE_CHANGED);
  assert.deepEqual({ ...done[0]!.data }, {
    project: "p", scene_id: "S-372", writer_role: "codex", terminal_id: "w1_codex", source_status: "completed",
    candidate_sha: null, event_type: "task_terminal", occurred_at: "2026-12-06T01:00:00.000Z", requires_recheck: true,
    kind: "done", excerpt: null,
  });
  const quota = fromJournalLine("p", line({ id: "a2", kind: "quota", status: "exit=1", detail: "hit usage limit token=abc123" }));
  assert.deepEqual(quota.map((e) => e.name), [EVENT_STATE_CHANGED, EVENT_ATTENTION]);
  assert.equal(quota[0]!.data.excerpt, "hit usage limit [redacted]");

  for (const kind of ["started", "heartbeat"]) assert.deepEqual(fromJournalLine("p", line({ id: "x", kind, status: "ok" })), []);
  assert.equal(fromJournalLine("p", line({ id: "a3", kind: "needs-input", status: "prompt" })).length, 2);
  assert.deepEqual(fromJournalLine("p", "not json"), []);
  assert.deepEqual(fromJournalLine("p", line({ id: "a4" })), []);
});

test("kind inference for pre-v1 lines", () => {
  assert.equal(inferKind(undefined, "exit=0"), "done");
  assert.equal(inferKind(undefined, "turn-ended"), "done");
  assert.equal(inferKind(undefined, "exit=2"), "failed");
  assert.equal(inferKind(undefined, "session-gone"), "stuck");
  assert.equal(inferKind(undefined, "429 rate limit"), "quota");
  assert.equal(inferKind("bogus", "crash"), "error");
});

test("redaction strips common secret shapes and caps length", () => {
  const text = redact("Authorization: Bearer abcdefghijklmnop sk-ABCDEFGHIJKLMNOP ghp_ABCDEFGHIJKLMNOPQR whsec_QUJDREVGR0hJSktM");
  assert.ok(text && !/abcdefghijklmnop|sk-ABC|ghp_ABC|whsec_QUJD/.test(text), text ?? "");
  assert.equal(redact("x".repeat(700) + " ok")!.length <= 600, true);
  assert.equal(redact("  "), null);
});

test("callback guard", () => {
  assert.equal(isPublicAddress("8.8.8.8"), true);

  for (const ip of ["10.1.2.3", "127.0.0.1", "169.254.1.1", "100.64.0.1", "::1", "fc00::1", "::ffff:10.0.0.1"]) {
    assert.equal(isPublicAddress(ip), false, ip);
  }

  const ports = new Set([443]);
  assert.equal(parseCallback("https://hooks.example.com/x?y=1", ports).host, "hooks.example.com");

  for (const bad of ["http://a.example.com/", "https://u:p@a.example.com/", "https://a.example.com:8443/", "https://10.0.0.1/"]) {
    assert.throws(() => parseCallback(bad, ports), GuardError, bad);
  }
});

function setup() {
  const dir = mkdtempSync(join(tmpdir(), "xh-events-"));
  const journal = join(dir, "agent-events.jsonl");
  writeFileSync(journal, line({ id: "old", kind: "done", status: "exit=0" }));

  const cfg: XhConfig = {
    journal, project: "jeecgbootXH", statePath: join(dir, "state.json"), allowedPorts: new Set([443]),
    subscriptionTtlSec: 3600, rotationWindowSec: 600, maxAttempts: 3, backoffBaseSec: 5, backoffCapSec: 60,
    timeoutMs: 1000, pollMs: 1000,
  };

  const sent: { target: Target; headers: Record<string, string>; body: string }[] = [];
  let status = 200;

  const transport = async (target: Target, headers: Record<string, string>, body: string) => {
    sent.push({ target, headers, body });
    const parsed = JSON.parse(body) as { type?: string; challenge?: string };

    return parsed.type === "verification" ? { status: 200, body: JSON.stringify({ challenge: parsed.challenge }) } : { status, body: "" };
  };

  let now = Date.parse("2026-12-06T01:00:00Z");
  const svc = new XhEventService(cfg, transport, async () => ["93.184.216.34"], () => now);

  return { dir, journal, cfg, svc, sent, setStatus: (s: number) => { status = s; }, advance: (ms: number) => { now += ms; } };
}

const subscribeBody = (sceneIds?: string[], name = EVENT_STATE_CHANGED) => ({
  jsonrpc: "2.0", id: 1, method: "events/subscribe",
  params: { name, arguments: { project: "jeecgbootXH", ...(sceneIds ? { scene_ids: sceneIds } : {}) },
    delivery: { mode: "webhook", url: "https://hooks.example.com/cb", secret: SECRET } },
});

test("subscribe verifies the callback, then delivers signed events from the journal", async () => {
  const t = setup();
  assert.equal(t.svc.ingestJournal(), 0, "first run starts at the end: no replay");
  const res = await t.svc.handleRpc("client-1", subscribeBody(["S-372"]));
  assert.ok(res && "result" in res, JSON.stringify(res));
  assert.equal(t.sent.length, 1);
  assert.match(t.sent[0]!.body, /"type":"verification"/);
  appendFileSync(t.journal, line({ id: "n1", kind: "done", card: "S-372", status: "exit=0" }));
  appendFileSync(t.journal, line({ id: "n2", kind: "done", card: "S-999", status: "exit=0" }));
  appendFileSync(t.journal, '{"v":1,"id":"half"');
  assert.equal(t.svc.ingestJournal(), 2);
  assert.equal(await t.svc.deliverDue(), 1);
  const delivered = t.sent[1]!;
  assert.equal(delivered.target.ip, "93.184.216.34");
  assert.equal(verify(SECRET, delivered.headers, delivered.body, Date.parse("2026-12-06T01:00:00Z")), true);
  const envelope = JSON.parse(delivered.body) as { eventId: string; data: { scene_id: string } };
  assert.equal(envelope.eventId, "evt_n1");
  assert.equal(envelope.data.scene_id, "S-372");
  assert.equal(t.svc.recent(10).length, 2);
  assert.deepEqual(t.svc.recent(10, undefined, "evt_n1").map((e) => e.id), ["evt_n2"]);
});

test("re-subscribe with the same secret skips verification; unsubscribe stops delivery", async () => {
  const t = setup();
  t.svc.ingestJournal();
  await t.svc.handleRpc("c", subscribeBody());
  await t.svc.handleRpc("c", subscribeBody());
  assert.equal(t.sent.length, 1);

  const un = await t.svc.handleRpc("c", { jsonrpc: "2.0", id: 2, method: "events/unsubscribe",
    params: { name: EVENT_STATE_CHANGED, arguments: { project: "jeecgbootXH" }, delivery: { url: "https://hooks.example.com/cb" } } });

  assert.deepEqual(un, { jsonrpc: "2.0", id: 2, result: {} });
  appendFileSync(t.journal, line({ id: "n3", kind: "done", status: "exit=0" }));
  t.svc.ingestJournal();
  assert.equal(await t.svc.deliverDue(), 0);
});

test("410 marks the subscription gone; 5xx retries with backoff", async () => {
  const t = setup();
  t.svc.ingestJournal();
  await t.svc.handleRpc("c", subscribeBody());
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

test("journal replaced by a new file is read from the start", async () => {
  const t = setup();
  t.svc.ingestJournal();
  const fresh = join(t.dir, "new.jsonl");
  writeFileSync(fresh, line({ id: "z1", kind: "stuck", status: "session-gone" }) + "x".repeat(10) + "\n");
  renameSync(fresh, t.journal);
  assert.equal(t.svc.ingestJournal(), 2);
  assert.equal(t.svc.recent(5).at(-1)!.data.kind, "stuck");
});

test("rpc surface: list, bad params, foreign methods, anonymous subscribe", async () => {
  const t = setup();
  const list = await t.svc.handleRpc(undefined, { jsonrpc: "2.0", id: 1, method: "events/list" });
  assert.equal((list!.result as { events: unknown[] }).events.length, 2);
  assert.equal(await t.svc.handleRpc("c", { jsonrpc: "2.0", id: 1, method: "tools/list" }), undefined);
  const anon = await t.svc.handleRpc(undefined, subscribeBody());
  assert.equal((anon!.error as { code: number }).code, -32003);
  const bad = await t.svc.handleRpc("c", { ...subscribeBody(), params: { ...subscribeBody().params, arguments: { project: "other" } } });
  assert.equal((bad!.error as { code: number }).code, -32602);

  const http = await t.svc.handleRpc("c", { ...subscribeBody(), params: { ...subscribeBody().params,
    delivery: { mode: "webhook", url: "http://hooks.example.com/cb", secret: SECRET } } });

  assert.equal((http!.error as { code: number }).code, -32015);
});
