import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { devNull, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterAll } from "vitest";
import { scan } from "../src/scan.js";
import type { Finding, ScanOptions } from "../src/types.js";

// Keep the developer's own git config (for example a global excludes file that ignores .env)
// out of the tests, so results are the same on every machine and in CI.
process.env.GIT_CONFIG_GLOBAL = devNull;
process.env.GIT_CONFIG_NOSYSTEM = "1";

/**
 * Fixture text may contain "§" to split a risky pattern, for example "dangerously§AllowBrowser".
 * makeProject() removes every "§" before writing the file. That way the test files themselves
 * don't contain the patterns, and running vibepatrol on this repo stays clean.
 */
const SPLIT_MARK = /§/g;

const created: string[] = [];

afterAll(() => {
  for (const dir of created) rmSync(dir, { recursive: true, force: true });
});

/** Create a temporary project from a map of relative paths to file contents. Returns its path. */
export function makeProject(files: Record<string, string | Buffer>): string {
  const root = mkdtempSync(join(tmpdir(), "vibepatrol-test-"));
  created.push(root);
  for (const [rel, contents] of Object.entries(files)) {
    const abs = join(root, rel);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, typeof contents === "string" ? contents.replace(SPLIT_MARK, "") : contents);
  }
  return root;
}

/** Turn a folder into a git repo and stage the given paths (staged files count as tracked). */
export function gitInit(root: string, add: string[] = []): void {
  execFileSync("git", ["init", "-q"], { cwd: root, stdio: "ignore" });
  if (add.length > 0) execFileSync("git", ["add", "--", ...add], { cwd: root, stdio: "ignore" });
}

/** True if git is installed. Git-dependent tests are skipped without it. */
export const hasGit = ((): boolean => {
  try {
    execFileSync("git", ["--version"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
})();

const ALPHABET = "aB3kQ9zX7mP2wL5nR8tY4vC6hJ1dF0gS";

/**
 * A random-looking (but deterministic) run of letters and digits. Secret-shaped fixtures are
 * built from this at runtime, so no real-looking key is ever written into the repo.
 */
export function fakeToken(length: number, seed = 7): string {
  let out = "";
  let x = seed;
  for (let i = 0; i < length; i++) {
    x = (x * 31 + 17) % 1009;
    out += ALPHABET[x % ALPHABET.length];
  }
  return out;
}

/** Scan a folder and return only the findings for one rule. */
export async function findingsFor(root: string, ruleId: string, options?: ScanOptions): Promise<Finding[]> {
  const result = await scan(root, options);
  return result.findings.filter((f) => f.ruleId === ruleId);
}
