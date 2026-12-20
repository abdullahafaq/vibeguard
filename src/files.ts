import { closeSync, existsSync, openSync, readdirSync, readFileSync, readSync, statSync } from "node:fs";
import { extname, join } from "node:path";
import { createIgnoreMatcher } from "./ignore.js";
import { isSecretScannable } from "./rules/util.js";
import type { IgnoreMatcher, SkippedFile, SourceFile } from "./types.js";

/** Folders that are never worth scanning: dependencies, build output, caches and virtualenvs. */
export const SKIPPED_DIRS: ReadonlySet<string> = new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  "out",
  ".next",
  ".nuxt",
  ".svelte-kit",
  ".vercel",
  ".turbo",
  "coverage",
  "vendor",
  ".venv",
  "venv",
  "__pycache__",
  "target",
]);

/** Files bigger than this are skipped by most rules (they are almost always generated). */
export const MAX_FILE_BYTES = 1024 * 1024;

/**
 * Files up to this size are still read by the secret rules, so a key hidden in a big file is not
 * missed. Bigger text files are reported as skipped instead of silently passing.
 */
export const MAX_SECRET_FILE_BYTES = 20 * 1024 * 1024;

/** How much of a file we sniff to decide if it is binary. */
const BINARY_SNIFF_BYTES = 8 * 1024;

/** Name of the project-level ignore file. */
export const IGNORE_FILE = ".vibepatrolignore";

/** Extensions of files that are binary by nature. They are never read and never listed as skipped. */
const BINARY_EXTS: ReadonlySet<string> = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".webp",
  ".avif",
  ".bmp",
  ".ico",
  ".icns",
  ".tif",
  ".tiff",
  ".heic",
  ".psd",
  ".ai",
  ".sketch",
  ".fig",
  ".woff",
  ".woff2",
  ".ttf",
  ".otf",
  ".eot",
  ".zip",
  ".gz",
  ".tgz",
  ".bz2",
  ".xz",
  ".7z",
  ".rar",
  ".tar",
  ".jar",
  ".war",
  ".apk",
  ".aab",
  ".ipa",
  ".mp3",
  ".mp4",
  ".m4a",
  ".wav",
  ".ogg",
  ".flac",
  ".mov",
  ".avi",
  ".mkv",
  ".webm",
  ".pdf",
  ".wasm",
  ".so",
  ".dylib",
  ".dll",
  ".exe",
  ".bin",
  ".o",
  ".a",
  ".class",
  ".pyc",
  ".sqlite",
  ".sqlite3",
  ".db",
  ".onnx",
  ".pt",
  ".pth",
  ".safetensors",
  ".parquet",
  ".npy",
]);

/** True for file types that are binary by nature, judged by the file name alone. */
export function isKnownBinaryName(relPath: string): boolean {
  return BINARY_EXTS.has(extname(relPath).toLowerCase());
}

export type TextEncoding = "utf8" | "utf16le" | "utf16be";

/** What the first bytes of a file say about it. */
export type Sniff =
  | { kind: "text"; encoding: TextEncoding; bom?: false }
  | { kind: "binary" }
  | { kind: "unsupported-encoding" }
  | { kind: "unreadable" };

export interface WalkResult {
  /** Text files up to 1 MB. Every rule reads these. */
  files: SourceFile[];
  /** Text files from 1 MB to 20 MB that can hold secrets. Only the secret rules read these. */
  largeFiles: SourceFile[];
  /** Every file found, including binary and large ones. Rules that only look at names use these. */
  allFiles: SourceFile[];
  /** Files that might hold text but could not be fully checked. */
  skipped: SkippedFile[];
  /** Project-relative paths of every .gitignore found inside the scan root. */
  gitignoreFiles: string[];
}

/** Decide what a block of leading bytes is: UTF-8, UTF-16 (with or without a BOM), an encoding we can't read, or binary. */
export function sniffBytes(head: Buffer): Sniff {
  const b = head;
  if (b.length >= 4 && b[0] === 0xff && b[1] === 0xfe && b[2] === 0 && b[3] === 0) {
    return { kind: "unsupported-encoding" };
  }
  if (b.length >= 4 && b[0] === 0 && b[1] === 0 && b[2] === 0xfe && b[3] === 0xff) {
    return { kind: "unsupported-encoding" };
  }
  if (b.length >= 2 && b[0] === 0xff && b[1] === 0xfe) return { kind: "text", encoding: "utf16le" };
  if (b.length >= 2 && b[0] === 0xfe && b[1] === 0xff) return { kind: "text", encoding: "utf16be" };
  if (!b.includes(0)) return { kind: "text", encoding: "utf8" };

  // NUL bytes and no BOM. UTF-16 text without a BOM has a NUL in every other byte.
  let evenNul = 0;
  let oddNul = 0;
  for (let i = 0; i < b.length; i++) {
    if (b[i] !== 0) continue;
    if (i % 2 === 0) evenNul++;
    else oddNul++;
  }
  const pairs = Math.floor(b.length / 2);
  const dominant = Math.max(evenNul, oddNul);
  const other = Math.min(evenNul, oddNul);
  if (pairs >= 8 && dominant / pairs > 0.3 && other / pairs < 0.05) {
    // The bytes between the NULs must look like plain text, otherwise this is just a binary file.
    let readable = 0;
    let nonNul = 0;
    for (const byte of b) {
      if (byte === 0) continue;
      nonNul++;
      if (byte === 9 || byte === 10 || byte === 13 || (byte >= 32 && byte < 127)) readable++;
    }
    if (nonNul > 0 && readable / nonNul > 0.95) {
      // ASCII text in UTF-16 LE has its NULs at odd offsets, in UTF-16 BE at even offsets.
      return { kind: "text", encoding: oddNul > evenNul ? "utf16le" : "utf16be", bom: false };
    }
  }
  return { kind: "binary" };
}

/** Read the first bytes of a file and classify it. Fails safe: a file we can't open is "unreadable". */
export function sniffFile(path: string): Sniff {
  let fd: number | undefined;
  try {
    fd = openSync(path, "r");
    const buffer = Buffer.alloc(BINARY_SNIFF_BYTES);
    const bytesRead = readSync(fd, buffer, 0, BINARY_SNIFF_BYTES, 0);
    return sniffBytes(buffer.subarray(0, bytesRead));
  } catch {
    return { kind: "unreadable" };
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

/** True when the file is binary or can't be read as text (a NUL byte in the first 8 KB, no BOM). */
export function isBinaryFile(path: string): boolean {
  return sniffFile(path).kind !== "text";
}

/**
 * Turn the raw bytes of a text file into a string. Handles UTF-8 (with or without a BOM) and
 * UTF-16 with a BOM in either byte order. Returns null for encodings we can't read.
 */
export function decodeText(bytes: Buffer): string | null {
  const sniff = sniffBytes(bytes.subarray(0, BINARY_SNIFF_BYTES));
  if (sniff.kind === "unsupported-encoding") return null;
  if (sniff.kind === "text" && sniff.encoding === "utf16le") {
    const start = sniff.bom === false ? 0 : 2;
    return bytes.subarray(start, start + ((bytes.length - start) & ~1)).toString("utf16le");
  }
  if (sniff.kind === "text" && sniff.encoding === "utf16be") {
    const start = sniff.bom === false ? 0 : 2;
    const body = Buffer.from(bytes.subarray(start, start + ((bytes.length - start) & ~1)));
    return body.swap16().toString("utf16le");
  }
  const text = bytes.toString("utf8");
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

/** Start of every JSON report vibepatrol writes (see src/report/json.ts). */
const OWN_REPORT_HEAD = '{\n  "tool": "vibepatrol"';

/**
 * True for a JSON report written by vibepatrol itself, for example by `--format json -o report.json`.
 * Reports quote the names of the problems they found, so scanning one would report them twice.
 */
export function isOwnReport(path: string): boolean {
  if (!path.endsWith(".json")) return false;
  let fd: number | undefined;
  try {
    fd = openSync(path, "r");
    const buffer = Buffer.alloc(64);
    const bytesRead = readSync(fd, buffer, 0, buffer.length, 0);
    const head = buffer.subarray(0, bytesRead).toString("utf8").replace(/\r\n/g, "\n");
    return head.startsWith(OWN_REPORT_HEAD);
  } catch {
    return false;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

/** Load `.vibepatrolignore` from the project root, if there is one. */
export function loadIgnoreFile(root: string): IgnoreMatcher | null {
  const path = join(root, IGNORE_FILE);
  if (!existsSync(path)) return null;
  try {
    return createIgnoreMatcher(readFileSync(path, "utf8"));
  } catch {
    return null;
  }
}

/**
 * Walk a project folder and return the files worth scanning.
 *
 * Skips the folders in SKIPPED_DIRS, symlinks (to avoid loops), anything matched by
 * `.vibepatrolignore` and vibepatrol's own JSON reports. Binary files are listed in `allFiles`
 * only. Text files over 1 MB go to `largeFiles` (up to 20 MB) for the secret rules. Anything that
 * might hold text but can't be fully checked ends up in `skipped`, so a scan is never a false
 * all-clear. Results are sorted so output is the same on every run.
 */
export function walk(root: string): WalkResult {
  const ignore = loadIgnoreFile(root);
  const files: SourceFile[] = [];
  const largeFiles: SourceFile[] = [];
  const allFiles: SourceFile[] = [];
  const skipped: SkippedFile[] = [];
  const gitignoreFiles: string[] = [];

  const visit = (absDir: string, relDir: string): void => {
    let entries: import("node:fs").Dirent[];
    try {
      entries = readdirSync(absDir, { withFileTypes: true });
    } catch {
      // An unreadable scan root is listed as "." so the scan is never reported as a clean 0 files.
      skipped.push({ file: relDir || ".", reason: "unreadable" });
      return;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

    for (const entry of entries) {
      const relPath = relDir ? `${relDir}/${entry.name}` : entry.name;
      const absPath = join(absDir, entry.name);

      if (entry.isSymbolicLink()) continue;

      if (entry.isDirectory()) {
        if (SKIPPED_DIRS.has(entry.name)) continue;
        if (ignore?.(relPath, true)) continue;
        visit(absPath, relPath);
        continue;
      }

      if (!entry.isFile()) continue;
      if (entry.name === ".gitignore") gitignoreFiles.push(relPath);
      if (ignore?.(relPath, false)) continue;

      let size = 0;
      try {
        size = statSync(absPath).size;
      } catch {
        if (!isKnownBinaryName(relPath)) skipped.push({ file: relPath, reason: "unreadable" });
        continue;
      }

      const file: SourceFile = { path: absPath, relPath, size };
      allFiles.push(file);
      if (isKnownBinaryName(relPath)) continue;
      if (isOwnReport(absPath)) continue;

      const sniff = sniffFile(absPath);
      if (sniff.kind === "binary") continue;
      if (sniff.kind === "unreadable") {
        skipped.push({ file: relPath, reason: "unreadable", size });
        continue;
      }
      if (sniff.kind === "unsupported-encoding") {
        skipped.push({ file: relPath, reason: "unsupported-encoding", size });
        continue;
      }
      if (size <= MAX_FILE_BYTES) {
        files.push(file);
        continue;
      }
      // Big text files: only worth reading when they can hold secrets.
      if (!isSecretScannable(relPath)) continue;
      if (size <= MAX_SECRET_FILE_BYTES) largeFiles.push(file);
      else skipped.push({ file: relPath, reason: "too-large", size });
    }
  };

  visit(root, "");
  skipped.sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : 0));
  return { files, largeFiles, allFiles, skipped, gitignoreFiles };
}
