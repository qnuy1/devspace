import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, test } from "node:test";
import assert from "node:assert/strict";
import { xhListContextFiles, xhSeedSnapshotIndex, xhWalkContextFiles } from "./fast-open.js";

const NAMES = new Set(["AGENTS.md", "CLAUDE.md"]);
const SKIPPED = new Set([".git", "node_modules"]);
const dirs: string[] = [];

after(() => {
  for (const dir of dirs) rmSync(dir, { recursive: true, force: true });
});

function sh(cwd: string, args: string[], env: NodeJS.ProcessEnv = {}): string {
  return execFileSync("git", args, { cwd, env: { ...process.env, ...env }, encoding: "utf8" }).trim();
}

function repo(): string {
  const root = mkdtempSync(join(tmpdir(), "xh-fast-open-"));
  dirs.push(root);
  sh(root, ["init", "-q", "-b", "main"]);
  sh(root, ["config", "user.email", "t@example.invalid"]);
  sh(root, ["config", "user.name", "t"]);

  return root;
}

function put(root: string, path: string, content = "x\n"): void {
  mkdirSync(join(root, path, ".."), { recursive: true });
  writeFileSync(join(root, path), content);
}

test("lists tracked and untracked instruction files, skips ignored dirs, nested repos and skipped names", async () => {
  const root = repo();
  put(root, ".gitignore", "ignored/\n");
  put(root, "AGENTS.md");
  put(root, "a/CLAUDE.md");
  put(root, "a/b/AGENTS.md");
  sh(root, ["add", "-A"]);
  sh(root, ["commit", "-qm", "init"]);
  put(root, "new/AGENTS.md"); // untracked, not ignored
  put(root, "ignored/AGENTS.md");
  put(root, "node_modules/pkg/AGENTS.md");
  put(root, "a/other.md");
  const nested = join(root, "nested");
  mkdirSync(nested);
  sh(nested, ["init", "-q"]);
  put(root, "nested/AGENTS.md");

  const listed = (await xhListContextFiles(root, NAMES, SKIPPED))?.map((p) => p.slice(root.length + 1)).sort();
  assert.deepEqual(listed, ["AGENTS.md", "a/CLAUDE.md", "a/b/AGENTS.md", "new/AGENTS.md"]);

  rmSync(join(root, "a/b/AGENTS.md"));
  const visited: string[] = [];
  await xhWalkContextFiles(root, NAMES, SKIPPED, async () => assert.fail("must not fall back"), (path, entry) => {
    assert.ok(entry.isFile());
    visited.push(path.slice(root.length + 1));
  });
  assert.deepEqual(visited.sort(), ["AGENTS.md", "a/CLAUDE.md", "new/AGENTS.md"]);
});

test("falls back to the upstream walk outside Git", async () => {
  const root = mkdtempSync(join(tmpdir(), "xh-fast-open-plain-"));
  dirs.push(root);
  assert.equal(await xhListContextFiles(root, NAMES, SKIPPED), undefined);
  let fellBack = false;
  await xhWalkContextFiles(root, NAMES, SKIPPED, async () => {
    fellBack = true;
  }, () => undefined);
  assert.ok(fellBack);
});

test("seeded snapshot index gives the same tree as a plain read-tree", async () => {
  const root = repo();
  put(root, ".gitignore", "*.log\n");
  put(root, "keep.txt", "1\n");
  put(root, "change.txt", "old\n");
  put(root, "gone.txt", "bye\n");
  sh(root, ["add", "-A"]);
  sh(root, ["commit", "-qm", "init"]);
  const head = sh(root, ["rev-parse", "HEAD"]);
  put(root, "change.txt", "new\n");
  sh(root, ["add", "change.txt"]); // staged in the real index
  put(root, "change.txt", "newer\n"); // and changed again in the work tree
  rmSync(join(root, "gone.txt"));
  put(root, "fresh.txt", "f\n");
  put(root, "skip.log", "l\n");

  const snapshot = async (seed: boolean): Promise<string> => {
    const dir = mkdtempSync(join(tmpdir(), "xh-fast-open-index-"));
    dirs.push(dir);
    const env = { GIT_INDEX_FILE: join(dir, "index") };
    const seeded = seed && (await xhSeedSnapshotIndex(root, env.GIT_INDEX_FILE, head, env));
    if (seed) assert.ok(seeded, "seeding should succeed");
    if (!seeded) sh(root, ["read-tree", head], env);
    sh(root, ["add", "-A", "--", "."], env);

    return sh(root, ["write-tree"], env);
  };

  assert.equal(await snapshot(true), await snapshot(false));
  assert.equal(await xhSeedSnapshotIndex(root, join(root, "unused"), undefined, {}), false);
});
