import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { detectFrontendSrc, isClientSide } from "./context.js";
import { walk } from "./files.js";
import { createGitHelpers } from "./git.js";
import { createIgnoreMatcher } from "./ignore.js";
import { ALL_RULES } from "./rules/index.js";
import type { Finding, IgnoreMatcher, Rule, RuleContext, ScanOptions, ScanResult } from "./types.js";
import { SEVERITY_RANK } from "./types.js";

/** Build the context object every rule receives. */
export function createContext(root: string): RuleContext {
  const absRoot = resolve(root);
  const { files, allFiles } = walk(absRoot);
  const git = createGitHelpers(absRoot);
  const frontendSrc = detectFrontendSrc(absRoot);

  const cache = new Map<string, string>();
  const readFile = (relPath: string): string => {
    const cached = cache.get(relPath);
    if (cached !== undefined) return cached;
    let text = "";
    try {
      text = readFileSync(join(absRoot, relPath), "utf8");
    } catch {
      text = "";
    }
    cache.set(relPath, text);
    return text;
  };

  const clientCache = new Map<string, boolean>();
  const clientSide = (relPath: string): boolean => {
    const cached = clientCache.get(relPath);
    if (cached !== undefined) return cached;
    const result = isClientSide(relPath, readFile(relPath), { frontendSrc });
    clientCache.set(relPath, result);
    return result;
  };

  let gitignore: IgnoreMatcher | null = null;
  const gitignorePath = join(absRoot, ".gitignore");
  if (existsSync(gitignorePath)) {
    try {
      gitignore = createIgnoreMatcher(readFileSync(gitignorePath, "utf8"));
    } catch {
      gitignore = null;
    }
  }

  return { root: absRoot, files, allFiles, readFile, git, isClientSide: clientSide, gitignore };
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

  return {
    root: ctx.root,
    filesScanned: ctx.files.length,
    findings,
    durationMs: Math.round(performance.now() - started),
  };
}
