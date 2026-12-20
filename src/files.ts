import { closeSync, existsSync, openSync, readdirSync, readFileSync, readSync, statSync } from "node:fs";
import { join } from "node:path";
import { createIgnoreMatcher } from "./ignore.js";
import type { IgnoreMatcher, SourceFile } from "./types.js";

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

/** Files bigger than this are skipped for content checks (they are almost always generated). */
export const MAX_FILE_BYTES = 1024 * 1024;

/** How much of a file we sniff to decide if it is binary. */
const BINARY_SNIFF_BYTES = 8 * 1024;

/** Name of the project-level ignore file. */
export const IGNORE_FILE = ".vibepatrolignore";

export interface WalkResult {
  /** Text files under 1 MB. Rules read these. */
  files: SourceFile[];
  /** Every file found, including binary and large ones. Rules that only look at names use these. */
  allFiles: SourceFile[];
}

/** True when the first 8 KB of the file contain a NUL byte, which text files never do. */
export function isBinaryFile(path: string): boolean {
  let fd: number | undefined;
  try {
    fd = openSync(path, "r");
    const buffer = Buffer.alloc(BINARY_SNIFF_BYTES);
    const bytesRead = readSync(fd, buffer, 0, BINARY_SNIFF_BYTES, 0);
    return buffer.subarray(0, bytesRead).includes(0);
  } catch {
    return true;
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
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
 * `.vibepatrolignore`, vibepatrol's own JSON reports, and (for content checks) binary files and
 * files over 1 MB.
 * Results are sorted so output is the same on every run.
 */
export function walk(root: string): WalkResult {
  const ignore = loadIgnoreFile(root);
  const files: SourceFile[] = [];
  const allFiles: SourceFile[] = [];

  const visit = (absDir: string, relDir: string): void => {
    let entries: import("node:fs").Dirent[];
    try {
      entries = readdirSync(absDir, { withFileTypes: true });
    } catch {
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
      if (ignore?.(relPath, false)) continue;

      let size = 0;
      try {
        size = statSync(absPath).size;
      } catch {
        continue;
      }

      const file: SourceFile = { path: absPath, relPath, size };
      allFiles.push(file);
      if (size > MAX_FILE_BYTES) continue;
      if (isBinaryFile(absPath)) continue;
      if (isOwnReport(absPath)) continue;
      files.push(file);
    }
  };

  visit(root, "");
  return { files, allFiles };
}
