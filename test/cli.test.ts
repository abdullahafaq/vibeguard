import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, type Io, main, WORKFLOW_YAML } from "../src/cli.js";
import { ALL_RULES } from "../src/rules/index.js";
import type { ScanResult, SkippedFile } from "../src/types.js";
import { VERSION } from "../src/version.js";
import { makeProject } from "./helpers.js";

// Lets a test force the scanner to report skipped files without needing a 20 MB fixture.
const forced = vi.hoisted(() => ({ skipped: [] as SkippedFile[] }));
vi.mock("../src/scan.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../src/scan.js")>();
  return {
    ...actual,
    scan: async (...args: Parameters<typeof actual.scan>): Promise<ScanResult> => {
      const result = await actual.scan(...args);
      return forced.skipped.length > 0 ? { ...result, skipped: forced.skipped } : result;
    },
  };
});
afterEach(() => {
  forced.skipped = [];
});

const ESC = String.fromCharCode(27);

interface Captured {
  code: number;
  stdout: string;
  stderr: string;
}

async function run(args: string[], cwd: string, extra: Partial<Io> = {}): Promise<Captured> {
  let stdout = "";
  let stderr = "";
  const code = await main(args, {
    stdout: (t) => {
      stdout += t;
    },
    stderr: (t) => {
      stderr += t;
    },
    isTTY: false,
    env: {},
    cwd,
    ...extra,
  });
  return { code, stdout, stderr };
}

/** A project with one high finding (VP005) and one low finding (VP011). */
function riskyProject(): string {
  return makeProject({
    "package.json": "{}\n",
    "supabase/migrations/0001.sql": "create table public.notes (id int);\n",
  });
}

/** A project with nothing to report. */
function cleanProject(): string {
  return makeProject({ "index.js": "console.log('hello');\n" });
}

describe("help and version", () => {
  it("--help prints usage and exits 0", async () => {
    const out = await run(["--help"], cleanProject());
    expect(out.code).toBe(EXIT_OK);
    expect(out.stdout).toContain("Usage");
    expect(out.stdout).toContain("--fail-on");
  });

  it("-v prints the version", async () => {
    const out = await run(["-v"], cleanProject());
    expect(out.stdout).toBe(`${VERSION}\n`);
  });
});

describe("scan exit codes", () => {
  it("exits 0 when nothing is found", async () => {
    const out = await run([], cleanProject());
    expect(out.code).toBe(EXIT_OK);
    expect(out.stdout).toContain("No issues found");
  });

  it("exits 1 when something is at or above --fail-on (default high)", async () => {
    const out = await run(["."], riskyProject());
    expect(out.code).toBe(EXIT_FINDINGS);
    expect(out.stdout).toContain("VP005");
  });

  it("respects --fail-on", async () => {
    const root = riskyProject();
    expect((await run(["--fail-on", "critical"], root)).code).toBe(EXIT_OK);
    expect((await run(["--fail-on", "none"], root)).code).toBe(EXIT_OK);
    expect((await run(["--fail-on", "low", "--ignore", "VP005"], root)).code).toBe(EXIT_FINDINGS);
    expect((await run(["--fail-on", "medium", "--ignore", "VP005"], root)).code).toBe(EXIT_OK);
  });

  it("accepts the scan subcommand and a path", async () => {
    const root = makeProject({ "app/supabase/migrations/1.sql": "create table notes (id int);\n" });
    const out = await run(["scan", "app"], root);
    expect(out.code).toBe(EXIT_FINDINGS);
    expect(out.stdout).toContain("scanning ./app");
  });

  it("--ignore skips rules, case-insensitively", async () => {
    const out = await run(["--ignore", "vp005,VP011"], riskyProject());
    expect(out.code).toBe(EXIT_OK);
    expect(out.stdout).toContain("No issues found");
  });
});

describe("usage errors exit 2", () => {
  it.each([
    [["--format", "xml"], "Unknown format"],
    [["--fail-on", "severe"], "Unknown --fail-on"],
    [["--ignore", "VP999"], 'Unknown rule id "VP999"'],
    [["--nope"], "Unknown option"],
    [["does-not-exist"], "Can't find"],
    [["a", "b"], "Expected one path"],
    [["explain"], "Which rule?"],
    [["explain", "VP404"], 'Unknown rule id "VP404"'],
  ])("%j", async (args, message) => {
    const out = await run(args as string[], cleanProject());
    expect(out.code).toBe(EXIT_ERROR);
    expect(out.stderr).toContain(message);
    expect(out.stdout).toBe("");
  });

  it("refuses to scan a single file", async () => {
    const root = cleanProject();
    const out = await run(["index.js"], root);
    expect(out.code).toBe(EXIT_ERROR);
    expect(out.stderr).toContain("is a file");
  });

  it.skipIf(process.platform === "win32" || process.getuid?.() === 0)(
    "refuses a folder it cannot read instead of reporting a clean scan",
    async () => {
      const root = makeProject({ "locked/a.ts": "export const a = 1;\n" });
      chmodSync(join(root, "locked"), 0o000);
      try {
        const out = await run(["locked"], root);
        expect(out.code).toBe(EXIT_ERROR);
        expect(out.stderr).toContain("Can't read");
        expect(out.stdout).not.toContain("No issues");
      } finally {
        chmodSync(join(root, "locked"), 0o755);
      }
    },
  );
});

describe("formats and output", () => {
  it("prints JSON", async () => {
    const out = await run(["--format", "json"], riskyProject());
    const json = JSON.parse(out.stdout);
    expect(json.summary.high).toBe(1);
    expect(json.findings[0].ruleId).toBe("VP005");
  });

  it("prints SARIF and Markdown", async () => {
    const root = riskyProject();
    expect(JSON.parse((await run(["-f", "sarif"], root)).stdout).version).toBe("2.1.0");
    expect((await run(["-f", "markdown"], root)).stdout).toContain("## vibepatrol report");
  });

  it("-o writes the report to a file and keeps stdout empty", async () => {
    const root = riskyProject();
    const out = await run(["-f", "sarif", "-o", "reports/vibepatrol.sarif"], root);
    expect(out.code).toBe(EXIT_FINDINGS);
    expect(out.stdout).toBe("");
    expect(out.stderr).toContain("wrote sarif report to reports/vibepatrol.sarif");
    const sarif = JSON.parse(readFileSync(join(root, "reports/vibepatrol.sarif"), "utf8"));
    expect(sarif.runs[0].results.length).toBeGreaterThan(0);
  });

  it("uses colour only on a terminal without NO_COLOR or --no-color", async () => {
    const root = riskyProject();
    expect((await run([], root, { isTTY: true })).stdout).toContain(ESC);
    expect((await run([], root, { isTTY: true, env: { NO_COLOR: "1" } })).stdout).not.toContain(ESC);
    expect((await run(["--no-color"], root, { isTTY: true })).stdout).not.toContain(ESC);
    expect((await run([], root, { isTTY: false })).stdout).not.toContain(ESC);
  });

  it("-q prints only findings and the summary", async () => {
    const out = await run(["-q"], riskyProject());
    expect(out.stdout).not.toContain("scanning");
    expect(out.stdout).not.toContain("Why");
    expect(out.stdout).toContain("0 critical · 1 high · 0 medium · 1 low");
  });
});

describe("explain and rules", () => {
  it("explain prints the full walkthrough for a rule", async () => {
    const out = await run(["explain", "vp005"], cleanProject());
    expect(out.code).toBe(EXIT_OK);
    expect(out.stdout).toContain("Supabase table without Row Level Security");
    expect(out.stdout).toContain("Why it matters");
    expect(out.stdout).toContain("alter table public.todos enable row level security;");
    expect(out.stdout).toContain("https://supabase.com/docs/guides/database/postgres/row-level-security");
  });

  it("rules lists every rule", async () => {
    const out = await run(["rules"], cleanProject());
    expect(out.code).toBe(EXIT_OK);
    for (const rule of ALL_RULES) expect(out.stdout).toContain(`${rule.id}  `);
  });
});

describe("init", () => {
  it("creates a GitHub Actions workflow and explains the pre-commit hook", async () => {
    const root = cleanProject();
    const out = await run(["init"], root);
    expect(out.code).toBe(EXIT_OK);
    expect(out.stdout).toContain("Created .github/workflows/vibepatrol.yml");
    expect(out.stdout).toContain("pre-commit");
    expect(readFileSync(join(root, ".github/workflows/vibepatrol.yml"), "utf8")).toBe(WORKFLOW_YAML);
  });

  it("never overwrites an existing workflow", async () => {
    const root = makeProject({ ".github/workflows/vibepatrol.yml": "name: mine\n" });
    const out = await run(["init"], root);
    expect(out.code).toBe(EXIT_OK);
    expect(out.stdout).toContain("already exists");
    expect(readFileSync(join(root, ".github/workflows/vibepatrol.yml"), "utf8")).toBe("name: mine\n");
  });
});

describe("init husky hint", () => {
  it("appends to the hook instead of overwriting it", async () => {
    const out = await run(["init"], cleanProject());
    expect(out.stdout).toContain(">> .husky/pre-commit");
    expect(out.stdout).not.toMatch(/[^>]> \.husky\/pre-commit/);
  });

  it.skipIf(process.platform === "win32")(
    "prints a command that works when .husky does not exist yet",
    async () => {
      const root = makeProject({ "index.js": "1;\n" });
      const out = await run(["init"], root);
      const command =
        out.stdout
          .split("\n")
          .find((l) => l.includes(">> .husky/pre-commit"))
          ?.trim() ?? "";
      expect(command).toContain("mkdir -p .husky");
      execFileSync("sh", ["-c", command], { cwd: root });
      expect(readFileSync(join(root, ".husky/pre-commit"), "utf8")).toContain("vibepatrol");
    },
  );

  it("does not suggest mkdir when the hook already exists", async () => {
    const out = await run(["init"], makeProject({ ".husky/pre-commit": "npm test\n" }));
    expect(out.stdout).not.toContain("mkdir");
  });

  it("notices an existing hook", async () => {
    const root = makeProject({ ".husky/pre-commit": "npm test\n" });
    const out = await run(["init"], root);
    expect(out.stdout).toContain("you already have .husky/pre-commit");
    expect(readFileSync(join(root, ".husky/pre-commit"), "utf8")).toBe("npm test\n");
  });
});

describe("--output safety", () => {
  it("refuses to overwrite an existing file without --force", async () => {
    const root = makeProject({ "index.js": "1;\n", "report.json": "keep me\n" });
    const out = await run(["-f", "json", "-o", "report.json"], root);
    expect(out.code).toBe(EXIT_ERROR);
    expect(out.stderr).toContain("already exists");
    expect(out.stderr).toContain("--force");
    expect(readFileSync(join(root, "report.json"), "utf8")).toBe("keep me\n");
  });

  it("overwrites with --force", async () => {
    const root = makeProject({ "index.js": "1;\n", "report.json": "old\n" });
    const out = await run(["-f", "json", "-o", "report.json", "--force"], root);
    expect(out.code).toBe(EXIT_OK);
    expect(JSON.parse(readFileSync(join(root, "report.json"), "utf8")).tool).toBe("vibepatrol");
  });

  it("creates a new file without --force", async () => {
    const root = cleanProject();
    await run(["-f", "json", "-o", "new.json"], root);
    expect(existsSync(join(root, "new.json"))).toBe(true);
  });
});

describe("skipped files", () => {
  const skipped: SkippedFile[] = [{ file: "big.sql", reason: "too-large", size: 30_000_000 }];

  it("never prints an all-clear when files were skipped", async () => {
    forced.skipped = skipped;
    const out = await run([], cleanProject());
    expect(out.stdout).not.toContain("Nice");
    expect(out.stdout).toContain("Scan incomplete");
    expect(out.stdout).toContain("big.sql");
    expect(out.code).toBe(EXIT_OK);
  });

  it("--fail-on-skipped exits 1 when something was skipped, even with --fail-on none", async () => {
    forced.skipped = skipped;
    expect((await run(["--fail-on-skipped", "--fail-on", "none"], cleanProject())).code).toBe(EXIT_FINDINGS);
  });

  it("--fail-on-skipped exits 0 when nothing was skipped", async () => {
    expect((await run(["--fail-on-skipped"], cleanProject())).code).toBe(EXIT_OK);
  });

  it("includes the list in json and warns on stderr", async () => {
    forced.skipped = skipped;
    const out = await run(["-f", "json"], cleanProject());
    expect(JSON.parse(out.stdout).skipped).toEqual(skipped);
    expect(out.stderr).toContain("not fully checked");
  });

  it("help documents the new flags", async () => {
    const out = await run(["--help"], cleanProject());
    expect(out.stdout).toContain("--fail-on-skipped");
    expect(out.stdout).toContain("--force");
  });
});

describe("the Action is pinned to this release", () => {
  it("action.yml uses the exact version from package.json and never @latest", () => {
    const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as {
      version: string;
    };
    const action = readFileSync(new URL("../action.yml", import.meta.url), "utf8");
    const pins = [...action.matchAll(/vibepatrol@([^\s"]+)/g)].map((m) => m[1]);
    expect(pins.length).toBeGreaterThan(0);
    for (const pin of pins) expect(pin).toBe(pkg.version);
    expect(action).not.toContain("@latest");
    expect(action).toContain("fail-on-skipped");
  });
});
