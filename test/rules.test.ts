import { describe, expect, it } from "vitest";
import { ALL_RULES, getRule } from "../src/rules/index.js";
import { scan } from "../src/scan.js";
import { SEVERITIES } from "../src/types.js";
import { makeProject } from "./helpers.js";

describe("rule catalogue", () => {
  it("has exactly VP001 to VP018, in order", () => {
    expect(ALL_RULES.map((r) => r.id)).toEqual(
      Array.from({ length: 18 }, (_, i) => `VP${String(i + 1).padStart(3, "0")}`),
    );
  });

  it.each(ALL_RULES.map((r) => [r.id, r] as const))("%s has complete, plain-English help", (_id, rule) => {
    expect(SEVERITIES).toContain(rule.severity);
    expect(["secrets", "database", "ai", "web", "repo"]).toContain(rule.category);
    expect(rule.title.length).toBeGreaterThan(5);
    expect(rule.summary.length).toBeGreaterThan(20);
    expect(rule.why.length).toBeGreaterThan(80);
    expect(rule.fix.length).toBeGreaterThan(80);
    expect(rule.docs).toMatch(/^https:\/\//);
    // The first line of the fix is shown in the terminal, so it must stand on its own.
    const firstLine = rule.fix.split("\n")[0] ?? "";
    expect(firstLine.length).toBeLessThanOrEqual(110);
    expect(firstLine.endsWith(".")).toBe(true);
    // House style: no em dashes.
    for (const text of [rule.title, rule.summary, rule.why, rule.fix]) expect(text).not.toContain("\u2014");
  });

  it("getRule is case-insensitive", () => {
    expect(getRule("vp001")?.id).toBe("VP001");
    expect(getRule("VP999")).toBeUndefined();
  });
});

describe("scan", () => {
  it("sorts findings worst first and counts scanned files", async () => {
    const root = makeProject({
      "package.json": "{}\n",
      "supabase/a.sql": "create table notes (id int);\n",
      "server.js": "app.use(cors§());\n",
    });
    const result = await scan(root);
    expect(result.findings.map((f) => f.ruleId)).toEqual(["VP005", "VP008", "VP011"]);
    expect(result.filesScanned).toBe(3);
    expect(result.durationMs).toBeGreaterThanOrEqual(0);
  });

  it("skips ignored rules", async () => {
    const root = makeProject({ "supabase/a.sql": "create table notes (id int);\n" });
    const result = await scan(root, { ignoreRules: ["vp005"] });
    expect(result.findings).toEqual([]);
  });
});
