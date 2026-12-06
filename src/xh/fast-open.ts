// [xh] Faster open_workspace for large repositories.
//
// Upstream open_workspace does two things that scale with everything on disk, not with the project:
//  1. findAvailableAgentsFiles walks every directory under the root (only a fixed list of names is skipped),
//     including git-ignored ones such as nested worktrees, build output and logs. On jeecgbootXH that is about
//     a million entries and 40-80 s.
//  2. The review checkpoint snapshot starts from a fresh temporary index (`read-tree <parent>`), so the following
//     `add -A` has no stat cache and re-hashes every tracked file (about 8 s on jeecgbootXH).
//
// Both helpers below keep upstream results for normal projects and fall back to the upstream code path on any
// error, so a failure here costs speed, never correctness.

import { execFile } from "node:child_process";
import { copyFile, lstat, rm, stat, utimes } from "node:fs/promises";
import { basename, isAbsolute, join, resolve } from "node:path";
import { promisify } from "node:util";

const run = promisify(execFile);

type WalkEntry = { name: string; isFile(): boolean; isDirectory(): boolean };
type Visit = (path: string, entry: WalkEntry) => Promise<void> | void;
type Walk = (directory: string, visit: Visit) => Promise<void>;

/**
 * Lists instruction-file candidates under `root` with `git ls-files` (tracked plus untracked, honouring
 * .gitignore; nested repositories and worktrees are not entered). Returns undefined when `root` is not usable
 * as a Git work tree, so the caller walks the directory as upstream does.
 */
export async function xhListContextFiles(
  root: string,
  names: ReadonlySet<string>,
  skippedDirs: ReadonlySet<string>,
): Promise<string[] | undefined> {
  if (process.env.XH_FAST_OPEN === "0") return undefined;

  try {
    const inside = (await run("git", ["rev-parse", "--is-inside-work-tree"], { cwd: root })).stdout.trim();
    if (inside !== "true") return undefined;

    const { stdout } = await run(
      "git",
      ["-c", "core.quotePath=false", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
      { cwd: root, maxBuffer: 256 * 1024 * 1024 },
    );

    const paths = new Set<string>();

    for (const relativePath of stdout.split("\0")) {
      if (relativePath.length === 0) continue;

      const segments = relativePath.split("/");
      if (!names.has(segments[segments.length - 1] ?? "")) continue;
      if (segments.slice(0, -1).some((segment) => skippedDirs.has(segment))) continue;

      paths.add(join(root, ...segments));
    }

    return [...paths];
  } catch {
    return undefined;
  }
}

/**
 * Drop-in for upstream `walkWorkspace(root, visit)` when only instruction files are wanted: visits the files
 * Git lists (regular files only, like a Dirent walk) or falls back to the upstream walk.
 */
export async function xhWalkContextFiles(
  root: string,
  names: ReadonlySet<string>,
  skippedDirs: ReadonlySet<string>,
  fallback: Walk,
  visit: Visit,
): Promise<void> {
  const paths = await xhListContextFiles(root, names, skippedDirs);

  if (!paths) {
    await fallback(root, visit);

    return;
  }

  for (const path of paths) {
    let isFile = false;

    try {
      isFile = (await lstat(path)).isFile();
    } catch {
      continue; // tracked but deleted from the work tree
    }

    if (!isFile) continue;

    await visit(path, { name: basename(path), isFile: () => true, isDirectory: () => false });
  }
}

/**
 * Seeds the temporary snapshot index from the repository's own index and then loads `parent` with a single-tree
 * reset (`read-tree --reset`, no work-tree update), which yields the same entries as a plain `read-tree <parent>` but keeps the stat data
 * of unchanged files, so the following `add -A` only hashes what changed. Returns false (and leaves no index
 * behind) when that is not possible; the caller then does the upstream `read-tree`.
 */
export async function xhSeedSnapshotIndex(
  gitRoot: string,
  indexPath: string,
  parent: string | undefined,
  env: NodeJS.ProcessEnv,
): Promise<boolean> {
  if (!parent || process.env.XH_FAST_OPEN === "0") return false;

  try {
    const raw = (await run("git", ["rev-parse", "--git-path", "index"], { cwd: gitRoot })).stdout.trim();
    const sourceIndex = isAbsolute(raw) ? raw : resolve(gitRoot, raw);

    const sourceMtimeMs = (await stat(sourceIndex)).mtimeMs;
    await copyFile(sourceIndex, indexPath);
    // Racy-git: Git trusts an entry's stat data only if the file is older than the index file. A fresh copy
    // would look newer than the original and hide same-second edits, so date the copy a second before the
    // original instead (older is always safe: it only makes Git re-hash a few more files).
    const seededAt = Math.floor(sourceMtimeMs / 1000) - 1;
    await utimes(indexPath, seededAt, seededAt);
    await run("git", ["-c", "core.splitIndex=false", "read-tree", "--reset", parent], {
      cwd: gitRoot,
      env: { ...process.env, ...env },
    });

    return true;
  } catch {
    await rm(indexPath, { force: true }).catch(() => undefined);

    return false;
  }
}
