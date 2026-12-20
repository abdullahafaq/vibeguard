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

/** Prose and notebook files. Only the secret rules read these; pattern rules skip them to avoid flagging docs. */
const TEXT_EXTS = new Set([".md", ".mdx", ".txt", ".ipynb"]);

/** Extra config-like extensions that secret rules read, on top of CODE_EXTS. */
const SECRET_ONLY_EXTS = new Set([".env", ".gradle", ".plist", ".mk", ".dockerfile", ".npmrc", ".tpl"]);

/** Names (before any extension) of well-known build and deploy files that have no useful extension. */
const BUILD_FILE_NAMES =
  /^(?:dockerfile|containerfile|makefile|procfile|jenkinsfile|vagrantfile|gemfile|rakefile)(?:\.|$)/i;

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
  const name = basename(relPath);
  return /^\.env(?:\..+)?$/.test(name) || /^[^/]+\.env$/.test(name);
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

/**
 * Files the secret rules read: code and config, prose, notebooks, and any file without an
 * extension (Dockerfile, Makefile, Procfile, .envrc and so on). Lockfiles and minified bundles
 * are left out. Binary files never get this far, because the walker already filtered them.
 */
export function isSecretScannable(relPath: string): boolean {
  const name = basename(relPath).toLowerCase();
  if (GENERATED_NAMES.has(name) || isMinified(relPath)) return false;
  if (/^\.env(?:\..+)?$/.test(name)) return false;
  const ext = extname(name);
  if (CODE_EXTS.has(ext) || TEXT_EXTS.has(ext) || SECRET_ONLY_EXTS.has(ext)) return true;
  if (BUILD_FILE_NAMES.test(name)) return true;
  return ext === "";
}

/** Files that the secret rules read: normal text files plus the 1 MB to 20 MB ones. */
export function secretFiles(ctx: RuleContext): SourceFile[] {
  return [...ctx.files, ...ctx.largeFiles].filter((f) => isSecretScannable(f.relPath));
}

/** How secret-looking a string is: Shannon entropy in bits per character. */
export function shannonEntropy(text: string): number {
  if (!text) return 0;
  const counts = new Map<string, number>();
  for (const ch of text) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let bits = 0;
  const total = [...text].length;
  for (const n of counts.values()) {
    const p = n / total;
    bits -= p * Math.log2(p);
  }
  return bits;
}

/** True for a run of 4 or more consecutive letters or digits ("abcd", "1234", "4321"). */
function hasSequence(text: string): boolean {
  const lower = text.toLowerCase();
  let run = 1;
  let dir = 0;
  for (let i = 1; i < lower.length; i++) {
    const diff = lower.charCodeAt(i) - lower.charCodeAt(i - 1);
    const alnum = /[a-z0-9]/.test(lower[i] as string) && /[a-z0-9]/.test(lower[i - 1] as string);
    if (alnum && (diff === 1 || diff === -1) && (dir === 0 || dir === diff)) {
      dir = diff;
      run++;
      if (run >= 4) return true;
    } else {
      run = 1;
      dir = 0;
    }
  }
  return false;
}

/**
 * Does a value look like a real, live key rather than a made-up example? It needs enough
 * length and entropy, no repeated chunks and no "abcd" or "1234" style runs.
 */
export function looksLikeLiveKey(body: string): boolean {
  if (body.length < 16) return false;
  if (/(.{2,8})\1{2,}/.test(body)) return false;
  if (hasSequence(body)) return false;
  const bits = shannonEntropy(body);
  return body.length >= 32 ? bits >= 3.8 : bits >= 3.3;
}

/**
 * Files that document or demonstrate, rather than run: README and Markdown, docs/, examples/,
 * fixtures, tests and `*.example.*` files. A finding in one of these is real but rarely urgent.
 */
export function isDocLikePath(relPath: string): boolean {
  const lower = relPath.toLowerCase();
  const name = basename(lower);
  if (/^readme/.test(name) || /\.mdx?$/.test(name)) return true;
  if (/\.(?:test|spec)\.[a-z0-9]+$/.test(name)) return true;
  if (/(?:^|\.)(?:example|examples|sample|samples|template|tmpl)(?:\.|$)/.test(name)) return true;
  const dirs = lower.split("/").slice(0, -1);
  return dirs.some((dir) =>
    [
      "docs",
      "doc",
      "documentation",
      "examples",
      "example",
      "samples",
      "sample",
      "fixtures",
      "fixture",
      "__fixtures__",
      "test",
      "tests",
      "__tests__",
      "spec",
      "specs",
      "__mocks__",
      "e2e",
      "demo",
      "demos",
    ].includes(dir),
  );
}

/** True for Markdown, MDX and plain text documents, and README files of any kind. */
export function isDocTextPath(relPath: string): boolean {
  const name = basename(relPath.toLowerCase());
  return /^readme/.test(name) || /\.(?:mdx?|txt)$/.test(name);
}

/**
 * Lower a critical or high finding to medium when it sits in documentation, an example or a test,
 * unless `live` says the value looks like a real key. The message says so.
 */
export function adjustForDocs(
  relPath: string,
  severity: Severity,
  message: string,
  live = false,
): { severity: Severity; message: string } {
  if (live || !isDocLikePath(relPath)) {
    // A key in a Markdown or text document is capped at high, even when it looks live. It stays
    // critical in code.
    if (severity === "critical" && isDocTextPath(relPath)) {
      return { severity: "high", message: `${message} (found in documentation, rotate it if it is real)` };
    }
    return { severity, message };
  }
  if (severity !== "critical" && severity !== "high") return { severity, message };
  return { severity: "medium", message: `${message} (in documentation or examples)` };
}

export type CommentStyle = "c" | "sql" | "hash";

/**
 * Replace comments with spaces, keeping every other character in place so offsets and line
 * numbers stay valid. Strings are left alone, so a `//` inside "https://x" is not a comment.
 * "c" covers `//` and `/* *\/` (JavaScript, TypeScript, Firebase rules); "sql" covers `--` and `/* *\/`;
 * "hash" covers `#` (Python), and leaves triple-quoted strings alone.
 */
export function blankComments(text: string, style: CommentStyle): string {
  const parts: string[] = [];
  let copied = 0;
  const blank = (from: number, to: number): void => {
    parts.push(text.slice(copied, from), text.slice(from, to).replace(/[^\n\r]/g, " "));
    copied = to;
  };
  const n = text.length;
  let i = 0;
  while (i < n) {
    const ch = text[i] as string;
    const next = text[i + 1];
    if (style === "hash" && (ch === '"' || ch === "'") && text.startsWith(ch.repeat(3), i)) {
      const end = text.indexOf(ch.repeat(3), i + 3);
      i = end === -1 ? n : end + 3;
    } else if (style !== "hash" && ch === "/" && next === "*") {
      const end = text.indexOf("*/", i + 2);
      const to = end === -1 ? n : end + 2;
      blank(i, to);
      i = to;
    } else if (
      (style === "c" && ch === "/" && next === "/") ||
      (style === "sql" && ch === "-" && next === "-") ||
      (style === "hash" && ch === "#")
    ) {
      let to = text.indexOf("\n", i);
      if (to === -1) to = n;
      blank(i, to);
      i = to;
    } else if (ch === "'" || ch === '"' || ch === "`") {
      i++;
      while (i < n) {
        const c = text[i] as string;
        if (style !== "sql" && c === "\\") {
          i += 2;
          continue;
        }
        if (c === ch) {
          if (style === "sql" && text[i + 1] === ch) {
            i += 2;
            continue;
          }
          i++;
          break;
        }
        // Plain JavaScript strings end at the line break. Template literals and SQL strings may span lines.
        if (c === "\n" && style !== "sql" && ch !== "`") break;
        i++;
      }
    } else {
      i++;
    }
  }
  if (copied === 0) return text;
  parts.push(text.slice(copied));
  return parts.join("");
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

/**
 * Offset of the ")" that closes the call whose "(" is at `openParen`, or -1 if it is not closed
 * within `limit` characters. Understands nested brackets and string literals.
 */
export function matchingParen(text: string, openParen: number, limit = 20000): number {
  let depth = 0;
  let quote: string | null = null;
  const end = Math.min(text.length, openParen + limit);
  for (let i = openParen; i < end; i++) {
    const ch = text[i] as string;
    if (quote) {
      if (ch === "\\") i++;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === "`") quote = ch;
    else if (ch === "(" || ch === "[" || ch === "{") depth++;
    else if (ch === ")" || ch === "]" || ch === "}") {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

const JS_FAMILY = new Set([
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
]);

/**
 * File text with comments blanked out for JavaScript-family and Python files, so commented-out
 * code is not reported. Other files come back unchanged. Offsets and line numbers never move.
 */
export function withoutComments(relPath: string, text: string): string {
  const ext = extname(relPath).toLowerCase();
  if (JS_FAMILY.has(ext)) return blankComments(text, "c");
  return ext === ".py" ? blankComments(text, "hash") : text;
}

/**
 * Mark every character that sits inside a string literal (quotes included) in JavaScript-like
 * code. Code inside a template literal's `${...}` is not marked. Comments should be blanked first.
 * Regex literals are not understood, and a quote string ends at a line break, so one stray quote
 * cannot hide the rest of the file.
 */
export function stringMask(text: string): Uint8Array {
  const mask = new Uint8Array(text.length);
  const stack: number[] = []; // brace depth to return to at the end of each `${`
  let depth = 0;
  let mode: "code" | "'" | '"' | "`" = "code";
  for (let i = 0; i < text.length; i++) {
    const ch = text[i] as string;
    if (mode === "code") {
      if (ch === "'" || ch === '"' || ch === "`") {
        mode = ch;
        mask[i] = 1;
      } else if (ch === "{") depth++;
      else if (ch === "}") {
        if (stack.length > 0 && stack[stack.length - 1] === depth) {
          stack.pop();
          mode = "`";
          mask[i] = 1;
        } else if (depth > 0) depth--;
      }
      continue;
    }
    mask[i] = 1;
    if (ch === "\\") {
      if (i + 1 < text.length) mask[++i] = 1;
    } else if (ch === mode) {
      mode = "code";
    } else if (mode === "`" && ch === "$" && text[i + 1] === "{") {
      mask[++i] = 1;
      stack.push(depth);
      mode = "code";
    } else if (ch === "\n" && mode !== "`") {
      mode = "code";
      mask[i] = 0;
    }
  }
  return mask;
}
