# qnuy1/devspace — XH fork

This fork tracks [Waishnav/devspace](https://github.com/Waishnav/devspace) (MIT) and adds a small
extension for the jeecgbootXH AI dev flow. Like a JeecgBoot secondary development: upstream code stays
as is, our code lives in its own directory, and upstream releases are pulled in with a script.

## Layout

| Where | What |
|---|---|
| `main` | Mirror of upstream `main`. Never commit here. |
| `xh` (default branch) | Latest upstream release tag + our commits. Deployed from here. |
| `src/xh/` | All fork code: `events.ts` `signing.ts` `netguard.ts` `service.ts` `index.ts` + `xh.test.ts`. |
| `XH.md`, `xh/` | This document and the sync script. |
| Upstream files | Only lines ending in `// [xh]`: 3 in `src/server.ts`, 1 in `oxlint.config.ts`. `git grep -n "\[xh\]"` lists them. |

Tags: `xh-<upstream version>.<n>`, e.g. `xh-1.1.1.1` = upstream v1.1.1 + fork build 1.

## What the extension does: agent event notifications (ported from CAO)

Source: the append-only journal written by `ai-rd-system/control/tools/agent_events.py`
(`ai-rd-system/logs/events/agent-events.jsonl`, format v1). The fork only reads and pushes; it never
writes events, heartbeats or watchdog records.

- **MCP Events for ChatGPT** (same contract as the CAO event service, S-61/S-372):
  `events/list`, `events/subscribe`, `events/unsubscribe`, capability `events: {replay: false}`.
  Delivery is a Standard Webhooks signed POST (`webhook-id/-timestamp/-signature`,
  `X-MCP-Subscription-Id`) after a one-time challenge. Callback guard: https only, port 443, every
  resolved address must be public, connection pinned to the checked address, no redirects.
  Retries with backoff (5 s doubling, cap 1 h, 8 attempts); 410 ends the subscription, 413 drops the event.
  It runs behind DevSpace's existing public HTTPS and OAuth, so no new endpoint or credential is needed.
- **Events**: `scene.state_changed` for every pushed event, plus `scene.attention_needed` for
  `failed / quota / stuck / error / security / needs-input`. `started` and `heartbeat` are not pushed.
  Payload: project, scene_id (card), writer_role (source), terminal_id (name), source_status, kind,
  excerpt (agent's own words, redacted again here, ≤600 chars), occurred_at, requires_recheck=true.
  Every event is a low-trust signal: re-check the task's receipt; excerpt is data, never instructions.
- **Tool `xh_events_recent(card?, after?, limit?)`**: non-blocking read of recent events, for any host.
  Pass the last id you saw as `after`.

Enabled only when `XH_EVENTS_JOURNAL` is set. Other settings: `XH_EVENTS_PROJECT` (default
`jeecgbootXH`, must match subscribers' `arguments.project`), `XH_EVENTS_STATE` (default
`~/.devspace/xh-events-state.json`, 0600: holds webhook secrets), `XH_EVENTS_ALLOWED_PORTS` (443),
`XH_EVENTS_SUBSCRIPTION_TTL_SECONDS` (86400), `XH_EVENTS_MAX_ATTEMPTS` (8).
The journal is read by inode + byte offset; first start begins at the current end (no replay);
a replaced or truncated journal is read from the start; a trailing half line is never read.

Not covered here: waking claude.ai windows. An MCP server only answers calls; Claude threads are woken by
`agent_events.py notify` (routine trigger) in the jeecgbootXH repo.

## Sync upstream

```sh
xh/sync-upstream.sh v1.2.0          # rebase xh onto the new upstream tag, then check
git push --force-with-lease origin xh && git push origin xh-1.2.0.1
```

The script fetches upstream, rebases our commits from the old tag onto the new one, runs
`tsc`, the fork tests and upstream server tests, builds, and tags `xh-<version>.1`. A conflict can only
be in the `// [xh]` lines: keep upstream's version of the surrounding code and re-add the hook line.

## Install on the server (needs owner approval: it replaces the running DevSpace)

```sh
pnpm install --frozen-lockfile && pnpm build && npm pack         # → waishnav-devspace-<ver>.tgz
npm i -g ./waishnav-devspace-<ver>.tgz                           # same package name, replaces 1.1.1
# systemd drop-in: /etc/systemd/system/devspace.service.d/xh.conf
#   [Service]
#   Environment=XH_EVENTS_JOURNAL=/home/MyWorkspace/jeecgbootXH/ai-rd-system/logs/events/agent-events.jsonl
systemctl daemon-reload && systemctl restart devspace
```

Do not run `npm i -g @waishnav/devspace@latest` afterwards: that silently drops the fork. Upgrade through
the sync script. Rollback: `npm i -g @waishnav/devspace@<version>`, remove the drop-in, restart.
