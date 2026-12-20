import { createHash } from "node:crypto";
import { existsSync, readFileSync, realpathSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import { detectFrontendSrc, detectNextApp, isClientSide } from "./context.js";
import { decodeText, MAX_FILE_BYTES, walk } from "./files.js";
import { createGitHelpers } from "./git.js";
import { createLayeredMatcher, type GitignoreLayer } from "./ignore.js";
import { ALL_RULES } from "./rules/index.js";
import type { Finding, IgnoreMatcher, Rule, RuleContext, ScanOptions, ScanResult } from "./types.js";
import { SEVERITY_RANK } from "./types.js";

/** Find the git root by looking for a `.git` entry in this folder or a parent. Used when git itself is unavailable. */
function findGitRootByWalking(start: string): string | null {
  let dir = start;
  for (;;) {
    if (existsSync(join(dir, ".git"))) return dir;
    const parent = dirname(dir);
    if (parent === dir) return null;
    dir = parent;
  }
}

function readTextFile(path: string): string | null {
  try {
    return readFileSync(path, "utf8");
  } catch {
    return null;
  }
}

/**
 * Build one matcher out of every .gitignore that applies to the scan root: the ones in parent
 * folders up to the git root, the one in the root and any nested ones. Null if there are none.
 */
function buildGitignore(absRoot: string, gitTop: string | null, nested: string[]): IgnoreMatcher | null {
  const layers: GitignoreLayer[] = [];
  // Resolve symlinks (on macOS /var is /private/var) so git's answer and our path can be compared.
  const real = (path: string): string => {
    try {
      return realpathSync(path);
    } catch {
      return path;
    }
  };
  const realRoot = real(absRoot);
  const found = gitTop ?? findGitRootByWalking(realRoot);
  const top = found ? real(found) : null;
  if (top && top !== realRoot && realRoot.startsWith(top + sep)) {
    const chain: string[] = [];
    for (let dir = dirname(realRoot); ; dir = dirname(dir)) {
      chain.unshift(dir);
      if (dir === top || dirname(dir) === dir) break;
    }
    for (const dir of chain) {
      const text = readTextFile(join(dir, ".gitignore"));
      if (text === null) continue;
      layers.push({ dir: "", below: relative(dir, realRoot).split(sep).join("/"), text });
    }
  }
  const inside = [...nested].sort(
    (a, b) => a.split("/").length - b.split("/").length || (a < b ? -1 : a > b ? 1 : 0),
  );
  for (const rel of inside) {
    const text = readTextFile(join(absRoot, rel));
    if (text === null) continue;
    const dir = rel.includes("/") ? rel.slice(0, rel.lastIndexOf("/")) : "";
    layers.push({ dir, text });
  }
  return layers.length > 0 ? createLayeredMatcher(layers) : null;
}

/** Build the context object every rule receives. */
export function createContext(root: string): RuleContext {
  const absRoot = resolve(root);
  const { files, largeFiles, allFiles, skipped, gitignoreFiles } = walk(absRoot);
  const git = createGitHelpers(absRoot);
  const frontendSrc = detectFrontendSrc(absRoot);
  const nextApp = detectNextApp(absRoot);

  const cache = new Map<string, string>();
  const readFile = (relPath: string): string => {
    const cached = cache.get(relPath);
    if (cached !== undefined) return cached;
    let text = "";
    let small = true;
    try {
      const bytes = readFileSync(join(absRoot, relPath));
      small = bytes.length <= MAX_FILE_BYTES;
      text = decodeText(bytes) ?? "";
    } catch {
      text = "";
    }
    // Big files are read once by the secret rules and not kept in memory.
    if (small) cache.set(relPath, text);
    return text;
  };

  const clientCache = new Map<string, boolean>();
  const clientSide = (relPath: string): boolean => {
    const cached = clientCache.get(relPath);
    if (cached !== undefined) return cached;
    const result = isClientSide(relPath, readFile(relPath), { frontendSrc, nextApp });
    clientCache.set(relPath, result);
    return result;
  };

  const gitignore = buildGitignore(absRoot, git.topLevel(), gitignoreFiles);

  return {
    root: absRoot,
    files,
    largeFiles,
    allFiles,
    skipped,
    readFile,
    git,
    isClientSide: clientSide,
    gitignore,
  };
}

/** Collapse whitespace so reformatting a line does not change a finding's identity. */
function normaliseForFingerprint(text: string): string {
  return text.replace(/\s+/g, " ").trim();
}

/**
 * A stable id for a finding: sha256 (first 32 hex chars) of the rule id, the file and the
 * normalised matched text. The line number is left out on purpose, so moving code around or
 * committing again does not change the id.
 */
export function fingerprintOf(finding: Pick<Finding, "ruleId" | "file" | "snippet" | "message">): string {
  const matched = normaliseForFingerprint(finding.snippet ?? finding.message);
  return createHash("sha256")
    .update(`${finding.ruleId}\0${finding.file}\0${matched}`)
    .digest("hex")
    .slice(0, 32);
}

/** Worst first, then by rule id, file and line, so output is stable between runs. */
export function compareFindings(a: Finding, b: Finding): number {
  return (
    SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
    a.ruleId.localeCompare(b.ruleId) ||
    a.file.localeCompare(b.file) ||
    (a.line ?? 0) - (b.line ?? 0) ||
    (a.column ?? 0) - (b.column ?? 0)
  );
}

/**
 * Scan a project folder. Walks the files, runs every rule (minus any in `ignoreRules`),
 * removes duplicates and returns the findings sorted worst first.
 */
export async function scan(root: string, options: ScanOptions = {}): Promise<ScanResult> {
  const started = performance.now();
  const ctx = createContext(root);
  const skip = new Set((options.ignoreRules ?? []).map((id) => id.trim().toUpperCase()));
  const rules: Rule[] = ALL_RULES.filter((rule) => !skip.has(rule.id));

  const results = await Promise.all(rules.map(async (rule) => rule.check(ctx)));

  const seen = new Set<string>();
  const findings: Finding[] = [];
  for (const finding of results.flat()) {
    const key = `${finding.ruleId}|${finding.file}|${finding.line ?? ""}|${finding.message}`;
    if (seen.has(key)) continue;
    seen.add(key);
    findings.push(finding);
  }
  findings.sort(compareFindings);
  // Two identical alerts in one file get distinct ids, in the order they appear.
  const repeats = new Map<string, number>();
  for (const finding of findings) {
    const base = fingerprintOf(finding);
    const n = repeats.get(base) ?? 0;
    repeats.set(base, n + 1);
    finding.fingerprint =
      n === 0 ? base : createHash("sha256").update(`${base}#${n}`).digest("hex").slice(0, 32);
  }

  return {
    root: ctx.root,
    filesScanned: ctx.files.length + ctx.largeFiles.length,
    findings,
    skipped: ctx.skipped,
    durationMs: Math.round(performance.now() - started),
  };
}
