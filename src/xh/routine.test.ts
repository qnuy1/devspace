import assert from "node:assert/strict";
import { appendFileSync, chmodSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { RoutineConfigError, RoutineNotifier, loadRoutineConfig, summary, type RoutineConfig, type SinkState } from "./routine.js";
import { XhEventService } from "./service.js";

const URL1 = "https://api.anthropic.com/v1/claude_code/routines/trig_abc123/fire";

function writeConfig(dir: string, body: unknown, mode = 0o600): string {
  const p = join(dir, "notify.json");
  writeFileSync(p, JSON.stringify(body));
  chmodSync(p, mode);

  return p;
}

test("config: same shape as agent_events.py notify; missing file = off; bad file throws", () => {
  const dir = mkdtempSync(join(tmpdir(), "xh-rt-"));
  assert.equal(loadRoutineConfig(join(dir, "none.json")), null);
  const p = writeConfig(dir, { journal: "/x", state: "/var/lib/ai-agent-events/s", batch_seconds: 20,
    sinks: [{ type: "claude_routine", id: "arch", url: URL1, token_file: "/etc/ai-agent-events/routine.token", sources: ["codex", "watchdog"] }] });
  const cfg = loadRoutineConfig(p)!;
  assert.equal(cfg.sinks[0]!.minInterval, 120);
  assert.deepEqual(cfg.sinks[0]!.sources, ["codex", "watchdog"]);
  assert.throws(() => loadRoutineConfig(writeConfig(dir, { sinks: [{ type: "claude_routine", id: "a", url: "https://evil.example/fire", token_file: "/t" }] })), RoutineConfigError);
  assert.throws(() => loadRoutineConfig(writeConfig(dir, { sinks: [{ type: "claude_routine", id: "a", url: URL1, token_file: "/t", min_interval: 10 }] })));
  assert.throws(() => loadRoutineConfig(writeConfig(dir, { sinks: [{ type: "claude_routine", id: "a", url: URL1, token_file: "/t" }] }, 0o644)), /0600/);
});

test("summary carries metadata only; detail only from the watchdog", () => {
  const text = summary([{ id: "1", at: "t", kind: "done", source: "codex", name: "n", status: "exit=0", detail: "agent words" },
    { id: "2", kind: "stuck", source: "watchdog", name: "w", status: "session-gone", detail: "no output 10 min" }]);
  assert.ok(!text.includes("agent words"));
  assert.match(text, /说明：no output 10 min/);
  assert.match(text, /^\[agent-events\] 2 个智能体事件/);
});

function notifier(over: Partial<RoutineConfig> = {}) {
  const cfg: RoutineConfig = { batchSeconds: 20, sinks: [{ id: "arch", url: URL1, tokenFile: "/t", minInterval: 120,
    kinds: ["done", "failed", "quota", "stuck", "error", "security", "needs-input"], sources: ["codex", "claude", "queue", "watchdog", "block", "other"], cards: [] }], ...over };
  let now = 1_000_000;
  const fired: string[] = [];
  let ok = true;
  const states: Record<string, SinkState> = {};
  const n = new RoutineNotifier(cfg, states, async (_s, text) => { fired.push(text); return { ok, waitSec: 60 }; }, () => now);

  return { n, states, fired, advance: (ms: number) => { now += ms; }, setOk: (v: boolean) => { ok = v; } };
}

test("batching, urgent kinds, min interval and failure backoff", async () => {
  const t = notifier();
  t.n.offer({ id: "a", kind: "done", source: "codex" });
  await t.n.flush();
  assert.equal(t.fired.length, 0, "non-urgent waits for the batch window");
  t.advance(20_000);
  await t.n.flush();
  assert.equal(t.fired.length, 1);
  t.n.offer({ id: "b", kind: "quota", source: "codex" });
  await t.n.flush();
  assert.equal(t.fired.length, 1, "min_interval holds even urgent events");
  t.advance(120_000);
  t.setOk(false);
  await t.n.flush();
  assert.equal(t.fired.length, 2);
  assert.equal(t.states.arch!.pending.length, 1, "kept after a failed fire");
  t.advance(30_000);
  await t.n.flush();
  assert.equal(t.fired.length, 2, "backoff");
  t.advance(31_000);
  t.setOk(true);
  await t.n.flush();
  assert.equal(t.fired.length, 3);
  assert.equal(t.states.arch!.pending.length, 0);
});

test("filters and target changes", async () => {
  const t = notifier({ sinks: [{ id: "arch", url: URL1, tokenFile: "/t", minInterval: 120, kinds: ["failed"], sources: ["codex"], cards: ["S-372"] }] });
  t.n.offer({ id: "a", kind: "done", source: "codex", card: "S-372" });
  t.n.offer({ id: "b", kind: "failed", source: "claude", card: "S-372" });
  t.n.offer({ id: "c", kind: "failed", source: "codex", card: "S-1" });
  t.n.offer({ id: "d", kind: "failed", source: "codex", card: "S-372" });
  assert.deepEqual(t.states.arch!.pending.map((e) => e.id), ["d"]);
  const again = new RoutineNotifier({ batchSeconds: 20, sinks: [{ id: "arch", url: URL1, tokenFile: "/other", minInterval: 120, kinds: ["failed"], sources: ["codex"], cards: [] }] }, t.states);
  assert.equal(t.states.arch!.pending.length, 0, "a changed target never receives the old backlog");
  assert.ok(again);
});

test("service feeds new journal events to the Claude sink; a bad routine config leaves the rest running", async () => {
  const dir = mkdtempSync(join(tmpdir(), "xh-rts-"));
  const journal = join(dir, "j.jsonl");
  writeFileSync(journal, "");
  const routineConfig = writeConfig(dir, { batch_seconds: 0, sinks: [{ type: "claude_routine", id: "arch", url: URL1, token_file: "/t" }] });
  const fired: string[] = [];
  const base = { journal, project: "jeecgbootXH", allowedPorts: new Set([443]), subscriptionTtlSec: 3600, rotationWindowSec: 600,
    maxAttempts: 3, backoffBaseSec: 5, backoffCapSec: 60, timeoutMs: 1000, pollMs: 1000 };
  const svc = new XhEventService({ ...base, statePath: join(dir, "s.json"), routineConfig }, undefined, undefined, Date.now, () => {},
    async (_s, text) => { fired.push(text); return { ok: true, waitSec: 0 }; });
  appendFileSync(journal, `${JSON.stringify({ v: 1, id: "e1", at: "2026-12-06T01:00:00Z", source: "codex", kind: "failed", card: "S-372", name: "codex-builder-S-372-x", status: "exit=1" })}\n`);
  appendFileSync(journal, `${JSON.stringify({ v: 1, id: "e2", at: "2026-12-06T01:00:01Z", source: "codex", kind: "started", name: "x", status: "running" })}\n`);
  svc.ingestJournal();
  await (svc as unknown as { safeDeliver(): Promise<void> }).safeDeliver();
  assert.equal(fired.length, 1);
  assert.match(fired[0]!, /failed codex S-372 codex-builder-S-372-x exit=1/);
  assert.ok(!fired[0]!.includes("started"));
  const bad = writeConfig(mkdtempSync(join(tmpdir(), "xh-rtb-")), { sinks: [] });
  const svc2 = new XhEventService({ ...base, statePath: join(dir, "s2.json"), routineConfig: bad });
  assert.equal(svc2.health().journal, "tracking", "events still on");
});
