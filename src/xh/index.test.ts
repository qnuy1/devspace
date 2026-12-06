import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { createModernMcpServerAdapter } from "../mcp-modern-server.js";

test("a broken event state turns the feature off without touching DevSpace's request path", async () => {
  const dir = mkdtempSync(join(tmpdir(), "xh-iso-"));
  writeFileSync(join(dir, "j.jsonl"), "");
  writeFileSync(join(dir, "state.json"), "{broken");
  process.env.XH_EVENTS_ENABLED = "1";
  process.env.XH_EVENTS_JOURNAL = join(dir, "j.jsonl");
  process.env.XH_EVENTS_STATE = join(dir, "state.json");
  const { xhExtendServer, xhHandleRpc } = await import("./index.js");
  const adapter = createModernMcpServerAdapter({ name: "t", version: "1" }, {});
  assert.doesNotThrow(() => xhExtendServer(adapter.server, adapter.registrationTarget));
  let sent = false;
  const handled = await xhHandleRpc("c", { jsonrpc: "2.0", id: 1, method: "events/subscribe", params: {} }, () => { sent = true; });
  assert.equal(handled, false, "DevSpace answers the request as upstream would");
  assert.equal(sent, false);
  delete process.env.XH_EVENTS_ENABLED;
  delete process.env.XH_EVENTS_JOURNAL;
  delete process.env.XH_EVENTS_STATE;
});

test("off by default: without XH_EVENTS_ENABLED=1 there is no config", async () => {
  const { configFromEnv } = await import("./service.js");
  assert.equal(configFromEnv({ XH_EVENTS_JOURNAL: "/tmp/x" }), undefined);
  assert.equal(configFromEnv({ XH_EVENTS_ENABLED: "1" })?.journal.endsWith("agent-events.jsonl"), true);
});
