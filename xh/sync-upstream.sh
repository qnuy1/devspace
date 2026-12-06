#!/bin/sh
# [xh] Rebase the fork branch onto a new upstream release tag and verify. Usage: xh/sync-upstream.sh v1.2.0
set -eu
NEW=${1:?usage: xh/sync-upstream.sh <upstream tag, e.g. v1.2.0>}
cd "$(dirname "$0")/.."
[ "$(git rev-parse --abbrev-ref HEAD)" = xh ] || { echo "checkout xh first" >&2; exit 2; }
git diff --quiet && git diff --cached --quiet || { echo "working tree not clean" >&2; exit 2; }
git fetch upstream --tags
OLD=$(git describe --tags --abbrev=0 --match 'v[0-9]*' xh)
echo "rebasing xh: $OLD -> $NEW"
git rebase --onto "$NEW" "$OLD" xh
pnpm install --frozen-lockfile
pnpm exec tsc -p tsconfig.json --noEmit
env -u XH_EVENTS_ENABLED pnpm exec tsx --import ./bin/silence-sqlite-warning.js --test --test-concurrency=1 \
  src/xh/service.test.ts src/xh/index.test.ts src/xh/routine.test.ts src/server.test.ts src/server-oauth.test.ts src/mcp-modern-server.test.ts
pnpm lint
pnpm build
TAG="xh-${NEW#v}.1"
git tag -a "$TAG" -m "upstream $NEW + xh"
echo "ok: $TAG. hooks: $(git grep -n '\[xh\]' -- src oxlint.config.ts | wc -l) lines. push: git push --force-with-lease origin xh && git push origin $TAG"
