import { describe, expect, it } from "vitest";
import { renderJson } from "../src/report/json.js";
import { renderMarkdown } from "../src/report/markdown.js";
import { toSarif } from "../src/report/sarif.js";
import { countBySeverity, firstSentence, hasAtOrAbove, verdict } from "../src/report/summary.js";
import { renderText, wrap } from "../src/report/text.js";
import { ALL_RULES } from "../src/rules/index.js";
import type { ScanResult, SkippedFile } from "../src/types.js";
import { VERSION } from "../src/version.js";

const ESC = String.fromCharCode(27);

const result: ScanResult = {
  root: "/tmp/my-app",
  filesScanned: 143,
  durationMs: 210,
  skipped: [],
  findings: [
    {
      ruleId: "VP001",
      severity: "critical",
      file: "src/lib/ai.ts",
      line: 4,
      column: 41,
      message: "Anthropic API key in a file the browser loads",
      snippet: 'const client = new Anthropic({ apiKey: "sk-ant-••••••••3f2a" })',
      fingerprint: "abc123def456",
    },
    {
      ruleId: "VP005",
      severity: "high",
      file: "supabase/migrations/0001_init.sql",
      line: 12,
      column: 1,
      message: 'Table "public.notes" is created with Row Level Security off',
      snippet: "create table public.notes (",
    },
    {
      ruleId: "VP003",
      severity: "high",
      file: ".env | odd name",
      message: ".env is not in .gitignore",
    },
  ],
};

const clean: ScanResult = { root: "/tmp/my-app", filesScanned: 1, durationMs: 5, skipped: [], findings: [] };

describe("text report", () => {
  const text = renderText(result, { color: false, displayPath: "./my-app" });

  it("matches the documented layout", () => {
    const lines = text.split("\n");
    expect(lines[1]).toBe(`  vibepatrol ${VERSION}  scanning ./my-app`);
    expect(text).toContain("  ✖ CRITICAL  VP001  Secret key hardcoded in code\n");
    expect(text).toContain("    src/lib/ai.ts:4   Anthropic API key in a file the browser loads\n");
    expect(text).toContain('    > const client = new Anthropic({ apiKey: "sk-ant-••••••••3f2a" })\n');
    expect(text).toContain("    Why  Anyone who can see this file can copy the key and use it as you.\n");
    expect(text).toContain(
      "    Fix  Move the call to a server route and read the key from process.env. Then rotate the key.\n",
    );
    expect(text).toContain("         Run `vibepatrol explain VP001` for the full walkthrough.\n");
    expect(text).toContain("  ▲ HIGH      VP005  Supabase table without Row Level Security\n");
    expect(text).toContain(`  ${"─".repeat(42)}\n`);
    expect(text).toContain("  1 critical · 2 high · 0 medium · 0 low   in 143 files (0.21s)\n");
    expect(text).toContain("  Not safe to ship yet. Fix the critical ones first.\n");
  });

  it("has no colour codes when colour is off, and has them when it is on", () => {
    expect(text).not.toContain(ESC);
    expect(renderText(result, { color: true })).toContain(`${ESC}[31m`);
  });

  it("quiet mode prints only findings and the summary line", () => {
    const quiet = renderText(result, { color: false, quiet: true });
    expect(quiet).not.toContain("scanning");
    expect(quiet).not.toContain("Why");
    expect(quiet).not.toContain("> const");
    expect(quiet).toContain("src/lib/ai.ts:4");
    expect(quiet).toContain("1 critical · 2 high · 0 medium · 0 low");
  });

  it("celebrates a clean scan, with a reminder", () => {
    const out = renderText(clean, { color: false, displayPath: "." });
    expect(out).toContain("  ✔ No issues found in 1 file. Nice.\n");
    expect(out).toContain("not a full security review");
  });

  it("wraps long text", () => {
    const lines = wrap("word ".repeat(40), 60, 9);
    expect(lines.length).toBeGreaterThan(1);
    expect(lines.every((l) => l.length <= 51)).toBe(true);
  });
});

describe("json report", () => {
  it("is stable, complete JSON", () => {
    const json = JSON.parse(renderJson(result));
    expect(Object.keys(json)).toEqual([
      "tool",
      "version",
      "root",
      "filesScanned",
      "durationMs",
      "summary",
      "complete",
      "skipped",
      "findings",
    ]);
    expect(json.complete).toBe(true);
    expect(json.skipped).toEqual([]);
    expect(json.summary).toEqual({ critical: 1, high: 2, medium: 0, low: 0, total: 3 });
    expect(json.findings[0]).toEqual({
      ruleId: "VP001",
      severity: "critical",
      title: "Secret key hardcoded in code",
      file: "src/lib/ai.ts",
      line: 4,
      column: 41,
      message: "Anthropic API key in a file the browser loads",
      snippet: 'const client = new Anthropic({ apiKey: "sk-ant-••••••••3f2a" })',
      why: ALL_RULES[0]?.why,
      fix: ALL_RULES[0]?.fix,
      docs: ALL_RULES[0]?.docs,
      fingerprint: "abc123def456",
    });
    expect(json.findings[2].line).toBeNull();
    expect(json.findings[2].fingerprint).toBeNull();
  });
});

describe("sarif report", () => {
  const sarif = toSarif(result) as {
    $schema: string;
    version: string;
    runs: {
      tool: { driver: { name: string; version: string; rules: Record<string, unknown>[] } };
      results: {
        ruleId: string;
        ruleIndex: number;
        level: string;
        message: { text: string };
        locations: {
          physicalLocation: { artifactLocation: { uri: string }; region?: Record<string, number> };
        }[];
      }[];
    }[];
  };

  it("has the SARIF 2.1.0 shape GitHub expects", () => {
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.$schema).toContain("sarif-2.1.0");
    expect(sarif.runs).toHaveLength(1);
    const driver = sarif.runs[0]?.tool.driver;
    expect(driver?.name).toBe("vibepatrol");
    expect(driver?.version).toBe(VERSION);
    expect(driver?.rules).toHaveLength(ALL_RULES.length);
    for (const rule of driver?.rules ?? []) {
      expect(rule).toHaveProperty("id");
      expect(rule).toHaveProperty("shortDescription.text");
      expect(rule).toHaveProperty("fullDescription.text");
      expect(rule).toHaveProperty("help.text");
      expect(rule).toHaveProperty("help.markdown");
      expect(rule).toHaveProperty("defaultConfiguration.level");
      expect(rule).toHaveProperty(["properties", "security-severity"]);
    }
  });

  it("maps findings to results with levels and locations", () => {
    const [first, second, third] = sarif.runs[0]?.results ?? [];
    expect(first).toMatchObject({ ruleId: "VP001", ruleIndex: 0, level: "error" });
    expect(first?.locations[0]?.physicalLocation.artifactLocation.uri).toBe("src/lib/ai.ts");
    expect(first?.locations[0]?.physicalLocation.region).toEqual({ startLine: 4, startColumn: 41 });
    expect(first).toMatchObject({ partialFingerprints: { "vibepatrol/v1": "abc123def456" } });
    expect(second).not.toHaveProperty("partialFingerprints");
    expect(second?.ruleIndex).toBe(4);
    expect(third?.locations[0]?.physicalLocation.region).toBeUndefined();
    expect(third?.locations[0]?.physicalLocation.artifactLocation.uri).toBe(".env%20%7C%20odd%20name");
  });
});

describe("markdown report", () => {
  it("renders a summary, a table and how-to-fix sections", () => {
    const md = renderMarkdown(result);
    expect(md).toContain("## vibepatrol report");
    expect(md).toContain("**1 critical · 2 high · 0 medium · 0 low** in 143 files.");
    expect(md).toContain("| Severity | Rule | Where | What vibepatrol found |");
    expect(md).toContain("| CRITICAL | VP001 Secret key hardcoded in code | `src/lib/ai.ts:4` |");
    expect(md).toContain("`.env \\| odd name`");
    expect(md).toContain(
      "<summary><strong>VP005</strong> Supabase table without Row Level Security</summary>",
    );
  });

  it("says so when nothing is found", () => {
    expect(renderMarkdown(clean)).toContain("No issues found in 1 file.");
  });
});

describe("summary helpers", () => {
  it("count, compare and explain", () => {
    const counts = countBySeverity(result.findings);
    expect(counts).toEqual({ critical: 1, high: 2, medium: 0, low: 0, total: 3 });
    expect(hasAtOrAbove(result.findings, "critical")).toBe(true);
    expect(hasAtOrAbove(result.findings.slice(1), "critical")).toBe(false);
    expect(hasAtOrAbove(result.findings.slice(1), "low")).toBe(true);
    expect(verdict({ critical: 0, high: 0, medium: 1, low: 0, total: 1 })).toContain("Nothing critical");
    expect(firstSentence('One "two". Three.')).toBe('One "two".');
  });
});

describe("incomplete scans are never an all-clear", () => {
  const skipped: SkippedFile[] = [
    { file: "db/dump.sql", reason: "too-large", size: 30_000_000 },
    { file: "src/locked.ts", reason: "unreadable" },
    { file: "notes/old.txt", reason: "unsupported-encoding" },
  ];
  const partial: ScanResult = { ...clean, skipped };

  it("text report warns instead of saying Nice", () => {
    const out = renderText(partial, { color: false });
    expect(out).not.toContain("Nice");
    expect(out).not.toContain("✔");
    expect(out).toContain("Scan incomplete: 3 files could not be fully checked.");
    expect(out).toContain("db/dump.sql: over 20 MB");
    expect(out).toContain("src/locked.ts: could not be read");
    expect(out).toContain("notes/old.txt: unsupported text encoding");
    expect(out).toContain("not an all-clear");
    expect(renderText(partial, { color: false, quiet: true })).toContain("Scan incomplete");
  });

  it("text report also warns when there are findings", () => {
    const out = renderText({ ...result, skipped }, { color: false });
    expect(out).toContain("Scan incomplete");
    expect(out).toContain("1 critical · 2 high");
  });

  it("markdown report warns instead of saying no issues", () => {
    const md = renderMarkdown(partial);
    expect(md).not.toContain("not a full security review");
    expect(md).toContain("Scan incomplete: 3 files");
    expect(md).toContain("db/dump.sql: over 20 MB");
    expect(renderMarkdown({ ...result, skipped })).toContain("Scan incomplete");
  });

  it("json report lists the skipped files", () => {
    const json = JSON.parse(renderJson(partial));
    expect(json.complete).toBe(false);
    expect(json.skipped).toEqual(skipped);
  });

  it("sarif report carries them as warning notifications", () => {
    const sarif = toSarif(partial) as {
      runs: {
        invocations: { toolExecutionNotifications: { level: string; message: { text: string } }[] }[];
      }[];
    };
    const notes = sarif.runs[0]?.invocations[0]?.toolExecutionNotifications ?? [];
    expect(notes).toHaveLength(3);
    expect(notes[0]?.level).toBe("warning");
    expect(notes[0]?.message.text).toContain("db/dump.sql");
    const clean = toSarif({ ...partial, skipped: [] }) as typeof sarif;
    expect(clean.runs[0]?.invocations[0]?.toolExecutionNotifications).toEqual([]);
  });
});
