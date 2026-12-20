#!/usr/bin/env node
import { existsSync, mkdirSync, realpathSync, statSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { renderJson } from "./report/json.js";
import { renderMarkdown } from "./report/markdown.js";
import { renderSarif } from "./report/sarif.js";
import { hasAtOrAbove } from "./report/summary.js";
import { createPalette, type Palette, renderText, severityBadge, wrap } from "./report/text.js";
import { ALL_RULES, getRule } from "./rules/index.js";
import { scan } from "./scan.js";
import type { Severity } from "./types.js";
import { SEVERITIES } from "./types.js";
import { VERSION } from "./version.js";

/** Exit codes are part of the public interface. */
export const EXIT_OK = 0;
export const EXIT_FINDINGS = 1;
export const EXIT_ERROR = 2;

const FORMATS = ["text", "json", "sarif", "markdown"] as const;
type Format = (typeof FORMATS)[number];
const FAIL_ON = [...SEVERITIES, "none"] as const;
type FailOn = Severity | "none";
const COMMANDS = new Set(["scan", "explain", "rules", "init"]);

/** Where output goes. Injected so tests can capture it. */
export interface Io {
  stdout(text: string): void;
  stderr(text: string): void;
  /** True when stdout is a terminal (so colours make sense). */
  isTTY: boolean;
  /** Terminal width, if known. */
  columns?: number;
  env: Record<string, string | undefined>;
  cwd: string;
}

const HELP = `vibeguard ${VERSION}
A safety check for apps you built with AI.

Usage
  vibeguard [path]               Scan a folder (default: the current folder)
  vibeguard scan [path]          Same as above
  vibeguard explain <RULE_ID>    Explain a rule: why it matters and how to fix it
  vibeguard rules                List every rule
  vibeguard init [path]          Add a GitHub Actions workflow that runs vibeguard

Options
  -f, --format <format>      text, json, sarif or markdown (default: text)
  -o, --output <file>        Write the report to a file instead of the terminal
      --fail-on <severity>   Exit with code 1 if anything is at or above this severity:
                             critical, high, medium, low or none (default: high)
      --ignore <ids>         Skip rules, comma separated, e.g. --ignore VG008,VG011
      --no-color             Turn off colours (NO_COLOR=1 works too)
  -q, --quiet                Only print findings and the summary line
  -h, --help                 Show this help
  -v, --version              Show the version

Exit codes
  0  No findings at or above --fail-on
  1  Found something at or above --fail-on
  2  Usage error or something went wrong

Examples
  npx vibeguard
  npx vibeguard ./my-app --fail-on critical
  npx vibeguard --format sarif --output vibeguard.sarif
  npx vibeguard explain VG005
`;

class UsageError extends Error {}

interface ParsedArgs {
  command: "scan" | "explain" | "rules" | "init";
  target?: string;
  format: Format;
  output?: string;
  failOn: FailOn;
  ignore: string[];
  color: boolean;
  quiet: boolean;
  help: boolean;
  version: boolean;
}

function parse(argv: string[]): ParsedArgs {
  let values: Record<string, string | boolean | undefined>;
  let positionals: string[];
  try {
    const parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      strict: true,
      options: {
        format: { type: "string", short: "f" },
        output: { type: "string", short: "o" },
        "fail-on": { type: "string" },
        ignore: { type: "string" },
        "no-color": { type: "boolean" },
        quiet: { type: "boolean", short: "q" },
        help: { type: "boolean", short: "h" },
        version: { type: "boolean", short: "v" },
      },
    });
    values = parsed.values as Record<string, string | boolean | undefined>;
    positionals = parsed.positionals;
  } catch (error) {
    throw new UsageError((error as Error).message);
  }

  let command: ParsedArgs["command"] = "scan";
  const first = positionals[0];
  if (first !== undefined && COMMANDS.has(first)) {
    command = first as ParsedArgs["command"];
    positionals = positionals.slice(1);
  }
  if (positionals.length > 1) {
    throw new UsageError(`Expected one path or rule id, got ${positionals.length}: ${positionals.join(" ")}`);
  }

  const format = (values.format as string | undefined) ?? "text";
  if (!(FORMATS as readonly string[]).includes(format)) {
    throw new UsageError(`Unknown format "${format}". Use one of: ${FORMATS.join(", ")}.`);
  }
  const failOn = ((values["fail-on"] as string | undefined) ?? "high").toLowerCase();
  if (!(FAIL_ON as readonly string[]).includes(failOn)) {
    throw new UsageError(`Unknown --fail-on value "${failOn}". Use one of: ${FAIL_ON.join(", ")}.`);
  }

  const ignore = ((values.ignore as string | undefined) ?? "")
    .split(",")
    .map((id) => id.trim().toUpperCase())
    .filter(Boolean);
  for (const id of ignore) {
    if (!getRule(id)) {
      throw new UsageError(`Unknown rule id "${id}" in --ignore. Run "vibeguard rules" to see them all.`);
    }
  }

  return {
    command,
    target: positionals[0],
    format: format as Format,
    output: values.output as string | undefined,
    failOn: failOn as FailOn,
    ignore,
    color: !values["no-color"],
    quiet: Boolean(values.quiet),
    help: Boolean(values.help),
    version: Boolean(values.version),
  };
}

/** "./my-app", "." or an absolute path, for the header line. */
function displayPath(cwd: string, root: string): string {
  const rel = relative(cwd, root);
  if (!rel) return ".";
  if (rel.startsWith("..") || isAbsolute(rel)) return root;
  return `./${rel.split("\\").join("/")}`;
}

function useColor(args: ParsedArgs, io: Io, toFile: boolean): boolean {
  if (!args.color || toFile || !io.isTTY) return false;
  const noColor = io.env.NO_COLOR;
  return noColor === undefined || noColor === "";
}

async function runScan(args: ParsedArgs, io: Io): Promise<number> {
  const root = resolve(io.cwd, args.target ?? ".");
  if (!existsSync(root))
    throw new UsageError(`Can't find "${args.target ?? "."}". Check the path and try again.`);
  if (!statSync(root).isDirectory()) {
    throw new UsageError(
      `"${args.target}" is a file. vibeguard scans folders, so point it at your project folder.`,
    );
  }

  const result = await scan(root, { ignoreRules: args.ignore });
  const toFile = Boolean(args.output);
  let report: string;
  switch (args.format) {
    case "json":
      report = renderJson(result);
      break;
    case "sarif":
      report = renderSarif(result);
      break;
    case "markdown":
      report = renderMarkdown(result);
      break;
    default:
      report = renderText(result, {
        color: useColor(args, io, toFile),
        quiet: args.quiet,
        displayPath: displayPath(io.cwd, root),
        width: io.columns,
      });
  }

  if (args.output) {
    const outPath = resolve(io.cwd, args.output);
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, report);
    if (!args.quiet) {
      const n = result.findings.length;
      io.stderr(
        `vibeguard: wrote ${args.format} report to ${args.output} (${n} ${n === 1 ? "finding" : "findings"})\n`,
      );
    }
  } else {
    io.stdout(report);
  }

  if (args.failOn === "none") return EXIT_OK;
  return hasAtOrAbove(result.findings, args.failOn) ? EXIT_FINDINGS : EXIT_OK;
}

function indentBlock(text: string, spaces: number): string {
  const pad = " ".repeat(spaces);
  return text
    .split("\n")
    .map((line) => (line ? pad + line : line))
    .join("\n");
}

function runExplain(args: ParsedArgs, io: Io, c: Palette): number {
  if (!args.target)
    throw new UsageError('Which rule? For example: vibeguard explain VG001 (see "vibeguard rules").');
  const rule = getRule(args.target);
  if (!rule) {
    throw new UsageError(`Unknown rule id "${args.target}". Run "vibeguard rules" to see them all.`);
  }
  const out = [
    "",
    `  ${severityBadge(rule.severity, c)}  ${c.dim(rule.id)}  ${c.bold(rule.title)}`,
    c.dim(`  Category: ${rule.category}`),
    "",
    `  ${c.bold("What")}`,
    indentBlock(wrap(rule.summary, 100, 4).join("\n"), 4),
    "",
    `  ${c.bold("Why it matters")}`,
    indentBlock(wrap(rule.why, 100, 4).join("\n"), 4),
    "",
    `  ${c.bold("How to fix")}`,
    indentBlock(rule.fix, 4),
    "",
  ];
  if (rule.docs) out.push(`  ${c.bold("Docs")}  ${rule.docs}`, "");
  out.push(
    c.dim(`  To skip this rule: --ignore ${rule.id}. To skip files: list them in .vibeguardignore.`),
    "",
  );
  io.stdout(`${out.join("\n")}\n`);
  return EXIT_OK;
}

function runRules(io: Io, c: Palette): number {
  const out = ["", `  ${c.bold("vibeguard rules")}  ${c.dim(`(${ALL_RULES.length})`)}`, ""];
  for (const rule of ALL_RULES) {
    out.push(`  ${c.dim(rule.id)}  ${severityBadge(rule.severity, c)}  ${rule.title}`);
  }
  out.push("", c.dim("  Run `vibeguard explain <RULE_ID>` for the details of any rule."), "");
  io.stdout(`${out.join("\n")}\n`);
  return EXIT_OK;
}

/** The workflow `vibeguard init` writes. */
export const WORKFLOW_YAML = `name: vibeguard

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write
  actions: read

jobs:
  vibeguard:
    name: Security check
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: abdullahafaq/vibeguard@v0
        with:
          path: .
          fail-on: high
          sarif: true
`;

function runInit(args: ParsedArgs, io: Io, c: Palette): number {
  const root = resolve(io.cwd, args.target ?? ".");
  if (!existsSync(root) || !statSync(root).isDirectory()) {
    throw new UsageError(`Can't find the folder "${args.target ?? "."}".`);
  }
  const relWorkflow = ".github/workflows/vibeguard.yml";
  const workflowPath = join(root, relWorkflow);
  const out = [""];
  if (existsSync(workflowPath)) {
    out.push(`  ${c.yellow("•")} ${relWorkflow} already exists, so I left it alone.`);
  } else {
    mkdirSync(dirname(workflowPath), { recursive: true });
    writeFileSync(workflowPath, WORKFLOW_YAML, { flag: "wx" });
    out.push(`  ${c.green("✔")} Created ${relWorkflow}`);
    out.push(
      c.dim("    It runs on every push to main and every pull request, and fails the check on high or"),
    );
    out.push(c.dim("    critical findings. On public repos, results also show up in the Security tab."));
  }
  out.push(
    "",
    `  ${c.bold("Optional: check before every commit")}`,
    "  With husky:",
    `    ${c.cyan('echo "npx --yes vibeguard . --fail-on high --quiet" > .husky/pre-commit')}`,
    "  Without husky, put this in .git/hooks/pre-commit and run chmod +x on it:",
    `    ${c.cyan("#!/bin/sh")}`,
    `    ${c.cyan("npx --yes vibeguard . --fail-on high --quiet")}`,
    "",
  );
  io.stdout(`${out.join("\n")}\n`);
  return EXIT_OK;
}

/** Run the CLI. Returns the exit code instead of exiting, so it is easy to test. */
export async function main(argv: string[], io: Io): Promise<number> {
  let args: ParsedArgs;
  try {
    args = parse(argv);
  } catch (error) {
    io.stderr(`vibeguard: ${(error as Error).message}\nRun "vibeguard --help" for usage.\n`);
    return EXIT_ERROR;
  }

  if (args.help) {
    io.stdout(HELP);
    return EXIT_OK;
  }
  if (args.version) {
    io.stdout(`${VERSION}\n`);
    return EXIT_OK;
  }

  const c = createPalette(useColor(args, io, false));
  try {
    switch (args.command) {
      case "explain":
        return runExplain(args, io, c);
      case "rules":
        return runRules(io, c);
      case "init":
        return runInit(args, io, c);
      default:
        return await runScan(args, io);
    }
  } catch (error) {
    if (error instanceof UsageError) {
      io.stderr(`vibeguard: ${error.message}\n`);
    } else {
      io.stderr(`vibeguard: something went wrong: ${(error as Error).message ?? String(error)}\n`);
    }
    return EXIT_ERROR;
  }
}

/** True when this file is being run directly (not imported by a test). Follows npm's bin symlinks. */
function isEntryPoint(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return realpathSync(entry) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isEntryPoint()) {
  main(process.argv.slice(2), {
    stdout: (text) => process.stdout.write(text),
    stderr: (text) => process.stderr.write(text),
    isTTY: Boolean(process.stdout.isTTY),
    columns: process.stdout.columns,
    env: process.env,
    cwd: process.cwd(),
  }).then(
    (code) => {
      process.exitCode = code;
    },
    (error: unknown) => {
      process.stderr.write(`vibeguard: something went wrong: ${String(error)}\n`);
      process.exitCode = EXIT_ERROR;
    },
  );
}
