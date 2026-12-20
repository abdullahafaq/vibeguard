import type { IgnoreMatcher } from "./types.js";

/**
 * A small gitignore-style matcher. It supports the parts people actually use:
 *
 * - blank lines and `#` comments are skipped
 * - `*` matches anything except `/`, `?` matches one character, `**` matches across folders
 * - a trailing `/` means "folders only"
 * - a pattern with a `/` in it (other than at the end) is anchored to the project root
 * - a pattern without a `/` matches at any depth (`*.log` matches `a/b/c.log`)
 * - a leading `!` re-includes something an earlier pattern excluded
 *
 * Like git, once a folder is ignored, nothing inside it can be re-included.
 */

interface CompiledPattern {
  regex: RegExp;
  negate: boolean;
  dirOnly: boolean;
}

function globToRegex(glob: string): string {
  let out = "";
  let i = 0;
  while (i < glob.length) {
    const ch = glob[i] as string;
    if (ch === "*") {
      if (glob[i + 1] === "*") {
        // "**/" matches zero or more folders, a bare "**" matches anything.
        if (glob[i + 2] === "/") {
          out += "(?:.*/)?";
          i += 3;
        } else {
          out += ".*";
          i += 2;
        }
      } else {
        out += "[^/]*";
        i += 1;
      }
    } else if (ch === "?") {
      out += "[^/]";
      i += 1;
    } else if (ch === "\\" && i + 1 < glob.length) {
      out += escapeRegex(glob[i + 1] as string);
      i += 2;
    } else {
      out += escapeRegex(ch);
      i += 1;
    }
  }
  return out;
}

function escapeRegex(text: string): string {
  return text.replace(/[.+^${}()|[\]\\]/g, "\\$&");
}

function compile(line: string): CompiledPattern | null {
  let pattern = line.replace(/\s+$/, "");
  if (!pattern || pattern.startsWith("#")) return null;

  let negate = false;
  if (pattern.startsWith("!")) {
    negate = true;
    pattern = pattern.slice(1);
  }

  let dirOnly = false;
  if (pattern.endsWith("/")) {
    dirOnly = true;
    pattern = pattern.replace(/\/+$/, "");
  }

  const anchored = pattern.includes("/");
  pattern = pattern.replace(/^\/+/, "");
  if (!pattern) return null;

  const body = globToRegex(pattern);
  const regex = new RegExp(anchored ? `^${body}$` : `^(?:.*/)?${body}$`);
  return { regex, negate, dirOnly };
}

/** Parse the text of an ignore file into a list of compiled patterns. */
function parse(text: string): CompiledPattern[] {
  const patterns: CompiledPattern[] = [];
  for (const line of text.split(/\r?\n/)) {
    const compiled = compile(line);
    if (compiled) patterns.push(compiled);
  }
  return patterns;
}

/** Tri-state answer: true = ignored, false = explicitly re-included by "!", null = no pattern matched. */
type Verdict = boolean | null;

function createVerdictMatcher(text: string): (path: string, isDir: boolean) => Verdict {
  const patterns = parse(text);

  const matchOne = (path: string, isDir: boolean): Verdict => {
    let verdict: Verdict = null;
    for (const p of patterns) {
      if (p.dirOnly && !isDir) continue;
      if (p.regex.test(path)) verdict = !p.negate;
    }
    return verdict;
  };

  return (relPath: string, isDir: boolean): Verdict => {
    const clean = relPath.replace(/^\.\//, "").replace(/\/+$/, "");
    if (!clean) return null;
    const parts = clean.split("/");
    // If any parent folder is ignored, the path is ignored too.
    for (let i = 1; i < parts.length; i++) {
      if (matchOne(parts.slice(0, i).join("/"), true) === true) return true;
    }
    return matchOne(clean, isDir);
  };
}

/**
 * Build a matcher from the contents of a `.gitignore` or `.vibepatrolignore` file.
 * The matcher takes a project-relative posix path and whether it is a folder.
 */
export function createIgnoreMatcher(text: string): IgnoreMatcher {
  const verdict = createVerdictMatcher(text);
  return (relPath: string, isDir = false): boolean => verdict(relPath, isDir) === true;
}

/** One .gitignore file and the folder it lives in, relative to the scan root ("" for the root itself). */
export interface GitignoreLayer {
  /**
   * Folder of the .gitignore relative to the scan root, posix. Empty for the root. For a
   * .gitignore in a parent folder of the scan root this is negative: use `parentDepth`.
   */
  dir: string;
  /** For .gitignore files above the scan root: the path from that folder down to the scan root. */
  below?: string;
  text: string;
}

/**
 * Combine several .gitignore files the way git does. Deeper files override shallower ones, a file
 * only applies to paths under its own folder, and a folder that is ignored hides everything in it.
 * `layers` must be ordered from the outermost folder to the innermost.
 */
export function createLayeredMatcher(layers: GitignoreLayer[]): IgnoreMatcher {
  const compiled = layers.map((layer) => ({ layer, verdict: createVerdictMatcher(layer.text) }));

  const decide = (path: string, isDir: boolean): boolean => {
    let ignored = false;
    for (const { layer, verdict } of compiled) {
      let local: string;
      if (layer.below !== undefined) {
        // A parent folder's .gitignore sees the scan root as a subfolder.
        local = layer.below ? `${layer.below}/${path}` : path;
      } else if (layer.dir === "") {
        local = path;
      } else if (path.startsWith(`${layer.dir}/`)) {
        local = path.slice(layer.dir.length + 1);
      } else {
        continue;
      }
      const v = verdict(local, isDir);
      if (v !== null) ignored = v;
    }
    return ignored;
  };

  return (relPath: string, isDir = false): boolean => {
    const clean = relPath.replace(/^\.\//, "").replace(/\/+$/, "");
    if (!clean) return false;
    const parts = clean.split("/");
    for (let i = 1; i < parts.length; i++) {
      if (decide(parts.slice(0, i).join("/"), true)) return true;
    }
    return decide(clean, isDir);
  };
}
