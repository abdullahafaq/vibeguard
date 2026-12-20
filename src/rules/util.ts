import { basename, extname } from "node:path";
import { redact } from "../mask.js";
import type { Finding, RuleContext, Severity, SourceFile } from "../types.js";

/** Extensions we treat as code or config worth reading for secrets and risky patterns. */
const CODE_EXTS = new Set([
  ".js",
  ".jsx",
  ".ts",
  ".tsx",
  ".mjs",
  ".cjs",
  ".mts",
  ".cts",
  ".vue",
  ".svelte",
  ".astro",
  ".html",
  ".htm",
  ".py",
  ".rb",
  ".php",
  ".go",
  ".rs",
  ".java",
  ".kt",
  ".kts",
  ".swift",
  ".cs",
  ".dart",
  ".sh",
  ".bash",
  ".zsh",
  ".ps1",
  ".json",
  ".jsonc",
  ".yml",
  ".yaml",
  ".toml",
  ".ini",
  ".cfg",
  ".conf",
  ".properties",
  ".xml",
  ".tf",
  ".tfvars",
  ".sql",
]);

/** Prose files. Only the secret rule (VP001) reads these; pattern rules skip them to avoid flagging docs. */
const TEXT_EXTS = new Set([".md", ".mdx", ".txt"]);

/** Generated files that are noisy and never hand-written. */
const GENERATED_NAMES = new Set([
  "package-lock.json",
  "npm-shrinkwrap.json",
  "yarn.lock",
  "pnpm-lock.yaml",
  "bun.lock",
  "composer.lock",
  "poetry.lock",
  "cargo.lock",
  "gemfile.lock",
]);

/** True for `.env`, `.env.local`, `.env.production` and friends, including example files. */
export function isEnvFile(relPath: string): boolean {
  return /^\.env(?:\..+)?$/.test(basename(relPath));
}

/** True for files meant to be copied and filled in, like `.env.example` or `config.sample.json`. */
export function isExampleFile(relPath: string): boolean {
  return /(?:^|\.)(?:example|sample|template|dist|tmpl)(?:\.|$)/i.test(basename(relPath));
}

/** True for minified bundles and source maps, which are generated and not worth flagging. */
function isMinified(relPath: string): boolean {
  return /\.min\.[cm]?js$|\.map$/i.test(relPath);
}

/** Source code and config files (not prose, not lockfiles, not minified bundles, not .env files). */
export function isCodeFile(relPath: string): boolean {
  const name = basename(relPath).toLowerCase();
  if (GENERATED_NAMES.has(name) || isMinified(relPath) || isEnvFile(relPath)) return false;
  return CODE_EXTS.has(extname(name));
}

/** Code files plus prose (Markdown and .txt). Used by the secret rule. */
export function isSecretScannable(relPath: string): boolean {
  if (isCodeFile(relPath)) return true;
  return TEXT_EXTS.has(extname(relPath).toLowerCase());
}

export function codeFiles(ctx: RuleContext): SourceFile[] {
  return ctx.files.filter((f) => isCodeFile(f.relPath));
}

export function envFiles(ctx: RuleContext): SourceFile[] {
  return ctx.files.filter((f) => isEnvFile(f.relPath));
}

/** Turns character offsets into 1-based line and column numbers. */
export class LineIndex {
  private readonly starts: number[] = [0];
  readonly lines: string[];

  constructor(readonly text: string) {
    for (let i = 0; i < text.length; i++) {
      if (text.charCodeAt(i) === 10) this.starts.push(i + 1);
    }
    this.lines = text.split("\n").map((l) => l.replace(/\r$/, ""));
  }

  /** 1-based line and column for a character offset. */
  position(offset: number): { line: number; column: number } {
    let lo = 0;
    let hi = this.starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if ((this.starts[mid] as number) <= offset) lo = mid;
      else hi = mid - 1;
    }
    return { line: lo + 1, column: offset - (this.starts[lo] as number) + 1 };
  }

  /** The text of a 1-based line number. */
  lineText(line: number): string {
    return this.lines[line - 1] ?? "";
  }
}

const SNIPPET_MAX = 120;

/**
 * Trim a line for display, mask any secrets, then shorten very long lines around the match.
 * Masking happens before shortening, so a cut can never expose the middle of a key.
 */
export function makeSnippet(lineText: string, column = 1): string {
  const leading = lineText.length - lineText.trimStart().length;
  const trimmed = lineText.trim();
  const rawCol = Math.max(0, column - 1 - leading);
  const text = redact(trimmed);
  if (text.length <= SNIPPET_MAX) return text;
  // Masking shortens the line, so find where the match sits in the masked text.
  const col = redact(trimmed.slice(0, rawCol)).length;
  const start = Math.max(0, Math.min(col - 40, text.length - SNIPPET_MAX));
  const end = start + SNIPPET_MAX;
  return `${start > 0 ? "…" : ""}${text.slice(start, end)}${end < text.length ? "…" : ""}`;
}

/** Build a finding at a character offset in a file, with line, column and a masked snippet. */
export function findingAt(
  ruleId: string,
  severity: Severity,
  file: string,
  index: LineIndex,
  offset: number,
  message: string,
  snippet?: string,
): Finding {
  const { line, column } = index.position(offset);
  return {
    ruleId,
    severity,
    file,
    line,
    column,
    message,
    snippet: snippet ?? makeSnippet(index.lineText(line), column),
  };
}

/** Run a global regex over text and yield each match. Resets lastIndex so regexes can be reused. */
export function* matchAll(regex: RegExp, text: string): Generator<RegExpExecArray> {
  const re = regex.global ? regex : new RegExp(regex.source, `${regex.flags}g`);
  re.lastIndex = 0;
  let match = re.exec(text);
  while (match) {
    yield match;
    if (match[0].length === 0) re.lastIndex++;
    match = re.exec(text);
  }
}

/**
 * Should a secret-bearing file (.env, key file) be reported? Returns the severity to use, or null
 * when the file is safely ignored. Committed files are critical; files git would happily add are
 * `notIgnoredSeverity`.
 */
export function exposureOf(
  ctx: RuleContext,
  relPath: string,
  notIgnoredSeverity: Severity,
): { severity: Severity; committed: boolean } | null {
  if (ctx.git.isRepo()) {
    const tracked = ctx.git.isTracked(relPath);
    if (tracked) return { severity: "critical", committed: true };
    const ignored = ctx.git.isIgnored(relPath);
    if (ignored === false) return { severity: notIgnoredSeverity, committed: false };
    if (ignored === true) return null;
    // Git errored: fall through to reading .gitignore ourselves.
  }
  const covered = ctx.gitignore?.(relPath, false) ?? false;
  return covered ? null : { severity: notIgnoredSeverity, committed: false };
}

/** One argument of a function call, with its trimmed text and where it starts in the file. */
export interface CallArg {
  text: string;
  offset: number;
}

/**
 * Split the arguments of a call, given the offset of its opening "(". Understands nested
 * brackets and string literals, so `jwt.sign({ a: "x, y" }, secret)` gives two arguments.
 * Returns null if the call is not closed within `limit` characters.
 */
export function callArgs(text: string, openParen: number, limit = 2000): CallArg[] | null {
  const args: CallArg[] = [];
  let depth = 0;
  let start = openParen + 1;
  let quote: string | null = null;
  const end = Math.min(text.length, openParen + limit);

  const pushArg = (to: number): void => {
    const raw = text.slice(start, to);
    const lead = raw.length - raw.trimStart().length;
    if (raw.trim()) args.push({ text: raw.trim(), offset: start + lead });
  };

  for (let i = openParen + 1; i < end; i++) {
    const ch = text[i] as string;
    if (quote) {
      if (ch === "\\") i++;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === "`") quote = ch;
    else if (ch === "(" || ch === "[" || ch === "{") depth++;
    else if (ch === ")" || ch === "]" || ch === "}") {
      if (depth === 0) {
        pushArg(i);
        return args;
      }
      depth--;
    } else if (ch === "," && depth === 0) {
      pushArg(i);
      start = i + 1;
    }
  }
  return null;
}
