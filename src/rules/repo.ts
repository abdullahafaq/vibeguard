import { existsSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import type { Finding, Rule } from "../types.js";
import { isEnvFile, isExampleFile } from "./util.js";

// ---------------------------------------------------------------------------------------------
// VP011: missing or thin .gitignore
// ---------------------------------------------------------------------------------------------

const vp011: Rule = {
  id: "VP011",
  title: "Missing or thin .gitignore",
  severity: "low",
  category: "repo",
  summary: "The project has no .gitignore, or it doesn't cover node_modules or .env files.",
  why:
    'Without a .gitignore, "git add ." commits everything, including .env files full of keys and ' +
    "huge dependency folders. Most leaked keys on GitHub get there exactly this way: not on purpose, " +
    "just one add-everything commit.",
  fix: [
    "Add a .gitignore at the project root that covers dependencies, build output and env files.",
    "",
    "A good starting point for a JavaScript project:",
    "     node_modules/",
    "     dist/",
    "     .next/",
    "     .env",
    "     .env.*",
    "     !.env.example",
    "",
    "GitHub keeps ready-made templates for most languages at github.com/github/gitignore.",
  ].join("\n"),
  docs: "https://github.com/github/gitignore",
  check(ctx) {
    const hasPackageJson = existsSync(join(ctx.root, "package.json"));
    if (!ctx.git.isRepo() && !hasPackageJson) return [];

    // ctx.gitignore combines the project's .gitignore files with nested ones and the ones in parent
    // folders up to the git root, so a monorepo subfolder is judged by the rules that really apply.
    const ignore = ctx.gitignore;
    if (!ignore) {
      return [
        {
          ruleId: "VP011",
          severity: "low",
          file: ".gitignore",
          message:
            "No .gitignore in the project or any parent folder up to the git root, so git add . will commit everything",
        },
      ];
    }

    const findings: Finding[] = [];
    if (hasPackageJson && !ignore("node_modules", true)) {
      findings.push({
        ruleId: "VP011",
        severity: "low",
        file: ".gitignore",
        message: ".gitignore does not cover node_modules",
      });
    }
    // Judge each real .env file by the .gitignore files that apply to its own folder. With no .env
    // file yet, check the root and every folder that has its own .gitignore.
    const envFiles = ctx.allFiles
      .map((f) => f.relPath)
      .filter((rel) => isEnvFile(rel) && !isExampleFile(rel) && basename(rel).startsWith(".env"));
    let uncovered: boolean;
    if (envFiles.length > 0) {
      uncovered = envFiles.some((rel) => !ignore(rel, false));
    } else {
      const dirs = new Set([""]);
      for (const f of ctx.allFiles) {
        if (basename(f.relPath) === ".gitignore")
          dirs.add(dirname(f.relPath) === "." ? "" : dirname(f.relPath));
      }
      const covered = [...dirs].some((dir) => {
        const prefix = dir ? `${dir}/` : "";
        return ignore(`${prefix}.env`, false) || ignore(`${prefix}.env.local`, false);
      });
      uncovered = !covered;
    }
    if (uncovered) {
      findings.push({
        ruleId: "VP011",
        severity: "low",
        file: ".gitignore",
        message: ".gitignore does not cover .env files",
      });
    }
    return findings;
  },
};

export const repoRules: Rule[] = [vp011];
