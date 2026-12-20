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

/** Why a file could not be fully checked. "binary" is kept for completeness but is never reported for known binary types. */
export type SkipReason = "too-large" | "unreadable" | "unsupported-encoding" | "binary";

/** A file that might contain text but could not be fully checked. Shown so a scan is never a false all-clear. */
export interface SkippedFile {
  /** Path relative to the scan root, always with forward slashes. */
  file: string;
  reason: SkipReason;
  size?: number;
}

/** Small, fail-safe wrapper around the git CLI. Every method returns null when git can't answer. */
export interface GitHelpers {
  /** True when the scan root is inside a git work tree. */
  isRepo(): boolean;
  /** True if git tracks the file, false if not, null if git is unavailable. */
  isTracked(relPath: string): boolean | null;
  /** Absolute path of the git work tree root, or null when not in a repo or git is unavailable. */
  topLevel(): string | null;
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
  /**
   * Text files between 1 MB and 20 MB that can hold secrets. Only the secret rules (VP001, VP015,
   * VP016) read these. Other rules keep the 1 MB limit.
   */
  largeFiles: SourceFile[];
  /** Every file the walker saw, including binary and large ones. Used for name-based checks. */
  allFiles: SourceFile[];
  /** Files that might hold text but could not be fully checked. Copied into the scan result. */
  skipped: SkippedFile[];
  /** Read a file by its relative path. Cached, so calling it twice is cheap. */
  readFile(relPath: string): string;
  /** Git helpers for the scan root. */
  git: GitHelpers;
  /** Best guess at whether a file ends up in the browser. See src/context.ts. */
  isClientSide(relPath: string): boolean;
  /**
   * Matcher built from every .gitignore that applies: nested ones inside the project and the ones
   * in parent folders up to the git root. Null when no .gitignore exists anywhere. Used when git
   * is not available, and by VP011.
   */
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
  /**
   * Stable id for this alert: sha256 (first 32 hex chars) of the rule id, the file and the
   * normalised matched text, never the line number. The same alert keeps its id across commits.
   */
  fingerprint?: string;
}

export interface ScanResult {
  /** Absolute path of the folder that was scanned. */
  root: string;
  /** Files whose contents were really read by the rules (large secret-scanned files included). */
  filesScanned: number;
  findings: Finding[];
  /** Files that might hold text but could not be fully checked. Normal binaries are never listed. */
  skipped: SkippedFile[];
  durationMs: number;
}

export interface ScanOptions {
  /** Rule ids to skip, e.g. ["VP008"]. */
  ignoreRules?: string[];
}
