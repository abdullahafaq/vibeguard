import { execFileSync } from "node:child_process";
import type { GitHelpers } from "./types.js";

/**
 * Run git with an argument list (never a shell string). Returns stdout, or null if git is
 * missing or the command failed. `okCodes` lists exit codes that count as an answer.
 */
function runGit(
  cwd: string,
  args: string[],
  okCodes: number[] = [0],
): { code: number; stdout: string } | null {
  try {
    const stdout = execFileSync("git", args, {
      cwd,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      maxBuffer: 64 * 1024 * 1024,
      env: { ...process.env, GIT_OPTIONAL_LOCKS: "0" },
    });
    return { code: 0, stdout };
  } catch (error) {
    const status = (error as { status?: unknown }).status;
    if (typeof status === "number" && okCodes.includes(status)) {
      const stdout = (error as { stdout?: unknown }).stdout;
      return { code: status, stdout: typeof stdout === "string" ? stdout : "" };
    }
    return null;
  }
}

/** True when `cwd` is inside a git work tree. False when it isn't, or git isn't installed. */
export function isGitRepo(cwd: string): boolean {
  const result = runGit(cwd, ["rev-parse", "--is-inside-work-tree"]);
  return result?.stdout.trim() === "true";
}

/**
 * Git helpers bound to one scan root. Everything is fail-safe: if git is missing or errors,
 * the answer is null and rules fall back to reading .gitignore themselves.
 */
export function createGitHelpers(root: string): GitHelpers {
  const repo = isGitRepo(root);
  let tracked: Set<string> | null | undefined;
  let top: string | null | undefined;

  const loadTracked = (): Set<string> | null => {
    if (tracked !== undefined) return tracked;
    // ls-files prints paths relative to cwd, which is exactly the scan root.
    const result = repo ? runGit(root, ["ls-files", "-z", "--cached"]) : null;
    tracked = result ? new Set(result.stdout.split("\0").filter(Boolean)) : null;
    return tracked;
  };

  return {
    isRepo: () => repo,
    topLevel(): string | null {
      if (!repo) return null;
      if (top === undefined) {
        const result = runGit(root, ["rev-parse", "--show-toplevel"]);
        const out = result?.stdout.trim();
        top = out ? out : null;
      }
      return top;
    },
    isTracked(relPath: string): boolean | null {
      if (!repo) return null;
      const set = loadTracked();
      return set ? set.has(relPath) : null;
    },
    isIgnored(relPath: string): boolean | null {
      if (!repo) return null;
      // Exit 0 means ignored, 1 means not ignored, anything else is an error.
      const result = runGit(root, ["check-ignore", "-q", "--", relPath], [0, 1]);
      if (!result) return null;
      return result.code === 0;
    },
  };
}
