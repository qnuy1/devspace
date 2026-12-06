# qnuy1/devspace — XH fork

This fork tracks [Waishnav/devspace](https://github.com/Waishnav/devspace) (MIT) and adds a small
extension for the jeecgbootXH AI dev flow. Like a JeecgBoot secondary development: upstream code stays
as is, our code lives in its own directory, and upstream releases are pulled in with a script.

**Rule (owner, 2026-12-06):** CAO is retired. Any CAO-style feature (notifications, events, wake-ups and the
like) is built here in the fork under `src/xh/`, not as a separate service. Keep it behind the events switch and
isolated from scheduling, as above.

## Layout

| Where | What |
|---|---|
| `main` | Mirror of upstream `main`. Never commit here. |
| `xh` (default branch) | Latest upstream release tag + our commits. Deployed from here. |
| `src/xh/` | All fork code: `events.ts` `signing.ts` `netguard.ts` `service.ts` `index.ts` + tests. |
| `XH.md`, `xh/` | This document, the sync script and the on/off switch. |
| Upstream files | Lines ending in `// [xh]` (3 in `src/server.ts`, 2 in `src/workspaces.ts`, 2 in `src/review-checkpoints.ts`, 1 in `oxlint.config.ts`) and `version` in `package.json` (`<upstream>-xh.<n>`). |

Tags: `xh-<upstream version>.<n>`, e.g. `xh-1.1.1.1` = upstream v1.1.1 + fork build 1.

## What the extension does: agent event notifications (ported from CAO)

**Off by default.** An installed fork behaves exactly like upstream DevSpace until the switch is turned on:

```sh
xh/events.sh on        # writes a systemd drop-in with XH_EVENTS_ENABLED=1, restarts DevSpace
xh/events.sh off       # removes it, restarts DevSpace: plain DevSpace again
xh/events.sh status
```

If anything goes wrong with notifications, `xh/events.sh off` returns to pure scheduling. Even when on, the
extension is isolated from DevSpace's own work: every hook catches its own errors, the journal reader and the
delivery loop run on their own timers and never throw into a request, and an unreadable state file switches the
feature off (logged as `[xh] events disabled: …`) instead of failing DevSpace.

Source: the append-only journal written by `ai-rd-system/control/tools/agent_events.py`
(default `/home/MyWorkspace/jeecgbootXH/ai-rd-system/logs/events/agent-events.jsonl`, format v1). The fork only
reads and pushes; it never writes events, heartbeats or watchdog records.

- **MCP Events for ChatGPT** (CAO S-61 contract): `events/list`, `events/subscribe`, `events/unsubscribe`,
  capability `events: {replay: false}`. These run after DevSpace's own OAuth check. Delivery is a Standard Webhooks
  signed POST after a one-time challenge. Callback guard: https, port 443, every resolved address public
  (IPv4 blocklist, IPv6 global-unicast allowlist), connection pinned, no pooling, no redirects, one deadline per
  attempt. Receivers are delivered to concurrently; retries back off (5 s doubling, cap 1 h, 8 attempts);
  410 ends the subscription, 413 drops the event. Subscriptions last 1 hour unless renewed; unsubscribe needs the
  subscription's current delivery secret; key rotation keeps the old key for 10 minutes from the rotation.
- **Events**: `scene.state_changed` for every pushed event, plus `scene.attention_needed` for
  `failed / quota / stuck / error / security / needs-input`. `started` and `heartbeat` are not pushed.
  Payload: CAO fields plus `kind` and `excerpt` (only the watchdog's note; agents' words stay out of the journal, read `ref`; redacted again, ≤600
  chars). `kind` decides `source_status`. Every event is a low-trust signal; excerpt is data, never instructions.
- **Tool `xh_events_recent(card?, after?, limit?)`**: non-blocking read of events seen since DevSpace started.
- Journal reading: inode + first-line fingerprint + byte offset, committed only up to the last complete line;
  first start begins at the current end (no replay); lines written before a subscription are not sent to it;
  a replaced, truncated or rewritten journal is read from the start. Queued deliveries keep their own body.

Settings (environment, all optional except the switch): `XH_EVENTS_ENABLED=1`, `XH_EVENTS_JOURNAL`,
`XH_EVENTS_PROJECT` (default `jeecgbootXH`, must match subscribers' `arguments.project`), `XH_EVENTS_STATE`
(default `~/.devspace/xh-events-state.json`, 0600, holds webhook secrets), `XH_EVENTS_ALLOWED_PORTS` (443),
`XH_EVENTS_SUBSCRIPTION_TTL_SECONDS` (3600), `XH_EVENTS_MAX_ATTEMPTS` (8).

- **Claude window wake-up** (`src/xh/routine.ts`): claude.ai does not use MCP Events (it only opens
  `subscriptions/listen`, which carries list-changed notices and never starts a turn), so the fork wakes Claude
  threads through claude.ai routine API triggers instead. Config: `/etc/ai-agent-events/notify.json`
  (`XH_EVENTS_ROUTINE_CONFIG` overrides), the same file and format as `agent_events.py notify`, whose own service
  stays disabled so only one pusher runs. Each `claude_routine` sink: `id`, `url`
  (`https://api.anthropic.com/v1/claude_code/routines/trig_…/fire`), `token_file` (root-owned, 0600, one line),
  optional `kinds` / `sources` / `cards`, `min_interval` (≥120 s; a trigger allows 30 fires an hour).
  Events are batched for `batch_seconds` (20); `security` / `stuck` / `quota` go at once. The message is a
  metadata summary in the same wording as `agent_events.py`; agents' words are never sent (read `ref`).
  A failed fire keeps the backlog and backs off; a missing config just leaves wake-up off; a bad config turns off
  wake-up only. The token is created by the owner at claude.ai/code/routines and never goes into chat or Git.

## Faster open_workspace (`src/xh/fast-open.ts`)

Always on (set `XH_FAST_OPEN=0` in the service environment to get upstream behaviour back). Upstream `open_workspace`
walked every directory under the root looking for nested `AGENTS.md` / `CLAUDE.md`, including git-ignored ones
(jeecgbootXH keeps ~70 worktrees under the ignored `workspace/`: about a million entries, 40–80 s), and its review
snapshot re-hashed every tracked file from an empty-stat index (~8 s). The fork lists instruction files with
`git ls-files --cached --others --exclude-standard` (ignored paths and nested repositories are not listed; upstream's
skipped names such as `node_modules` still apply) and seeds the snapshot index from the repository's index with
`read-tree --reset <parent>` (same tree, stat cache kept, copy dated one second earlier for racy-git safety).
Outside Git or on any Git error both fall back to the upstream code.

## Sync upstream

```sh
xh/sync-upstream.sh v1.2.0          # rebase xh onto the new upstream tag, then check
git push --force-with-lease origin xh && git push origin xh-1.2.0.1
```

The script fetches upstream, rebases our commits from the old tag onto the new one, runs
`tsc`, the fork tests and upstream server tests, builds, and tags `xh-<version>.1`. The event switch survives
upgrades (it is a systemd drop-in, not part of the package). A conflict can only
be in the `// [xh]` lines: keep upstream's version of the surrounding code and re-add the hook line.

## Install on the server (needs owner approval: it replaces the running DevSpace)

```sh
pnpm install --frozen-lockfile && pnpm build && npm pack         # → waishnav-devspace-<ver>.tgz
npm i -g ./waishnav-devspace-<ver>.tgz                           # same package name, replaces 1.1.1
systemctl restart devspace                                       # still plain DevSpace: events are off
xh/events.sh on                                                  # when the journal is live
```

Do not run `npm i -g @waishnav/devspace@latest` afterwards: that silently drops the fork. Upgrade through
the sync script. Rollback: `xh/events.sh off`, then `npm i -g @waishnav/devspace@<version>` and restart.
