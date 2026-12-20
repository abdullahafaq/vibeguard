/** How bad a finding is. Ordered from worst to mildest. */
export type Severity = "critical" | "high" | "medium" | "low";

/** Every severity, worst first. Handy for sorting and summaries. */
export const SEVERITIES: readonly Severity[] = ["critical", "high", "medium", "low"];

/** Lower number means more serious. */
export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

export type Category = "secrets" | "database" | "ai" | "web" | "repo";

/** A file the walker found, with both an absolute and a project-relative (posix) path. */
export interface SourceFile {
  /** Absolute path on disk. */
  path: string;
  /** Path relative to the scan root, always with forward slashes. */
  relPath: string;
  /** Size in bytes. */
  size: number;
}

/** Small, fail-safe wrapper around the git CLI. Every method returns null when git can't answer. */
export interface GitHelpers {
  /** True when the scan root is inside a git work tree. */
  isRepo(): boolean;
  /** True if git tracks the file, false if not, null if git is unavailable. */
  isTracked(relPath: string): boolean | null;
  /** True if .gitignore rules cover the file, false if not, null if git is unavailable. */
  isIgnored(relPath: string): boolean | null;
}

/** Answers "would git ignore this path?" using gitignore-style patterns. */
export type IgnoreMatcher = (relPath: string, isDir?: boolean) => boolean;

/** Everything a rule gets to look at. */
export interface RuleContext {
  /** Absolute path of the folder being scanned. */
  root: string;
  /** Text files under 1 MB. These are the files whose contents rules read. */
  files: SourceFile[];
  /** Every file the walker saw, including binary and large ones. Used for name-based checks. */
  allFiles: SourceFile[];
  /** Read a file by its relative path. Cached, so calling it twice is cheap. */
  readFile(relPath: string): string;
  /** Git helpers for the scan root. */
  git: GitHelpers;
  /** Best guess at whether a file ends up in the browser. See src/context.ts. */
  isClientSide(relPath: string): boolean;
  /** Matcher built from the root .gitignore, or null if there isn't one. Used when git is not available. */
  gitignore: IgnoreMatcher | null;
}

export interface Rule {
  /** Stable public id, e.g. "VP001". */
  id: string;
  title: string;
  severity: Severity;
  category: Category;
  /** One line: what the problem is. */
  summary: string;
  /** Plain-English reason it matters (2 to 3 sentences). The first sentence is shown in the terminal. */
  why: string;
  /** Plain-English steps to fix it. The first line is shown in the terminal. */
  fix: string;
  /** Link to official docs about the fix. */
  docs?: string;
  check(ctx: RuleContext): Finding[] | Promise<Finding[]>;
}

export interface Finding {
  ruleId: string;
  /** Usually the rule's severity, but some rules raise or lower it based on what they find. */
  severity: Severity;
  /** Relative path with forward slashes. */
  file: string;
  /** 1-based line number. */
  line?: number;
  /** 1-based column number. */
  column?: number;
  /** Specific, e.g. "Anthropic API key in a file the browser loads". */
  message: string;
  /** The offending line with any secret masked. */
  snippet?: string;
}

export interface ScanResult {
  /** Absolute path of the folder that was scanned. */
  root: string;
  filesScanned: number;
  findings: Finding[];
  durationMs: number;
}

export interface ScanOptions {
  /** Rule ids to skip, e.g. ["VP008"]. */
  ignoreRules?: string[];
}
