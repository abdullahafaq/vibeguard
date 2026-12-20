import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { scan } from "../src/scan.js";
import { GENERATED } from "./fixtures/generated.js";
import { makeProject } from "./helpers.js";

/**
 * The fixture corpus: small sample projects under test/fixtures/vulnerable and test/fixtures/safe,
 * and test/fixtures/expected.json, which lists the exact rule ids each one must produce.
 *
 * The files on disk are real and scannable in place: CI runs the built CLI on test/fixtures/safe
 * (must pass) and test/fixtures/vulnerable (must fail). A few files can't be committed as text, so
 * test/fixtures/generated.ts adds them at test time: env files, other encodings, huge and binary
 * files, and anything shaped like a real key.
 */

const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), "fixtures");

type Expected = { vulnerable: Record<string, string[]>; safe: Record<string, string[]> };
const expected = JSON.parse(readFileSync(join(FIXTURES, "expected.json"), "utf8")) as Expected;

function walkFiles(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir).sort()) {
    const abs = join(dir, name);
    if (statSync(abs).isDirectory()) out.push(...walkFiles(abs));
    else out.push(abs);
  }
  return out;
}

/** Turn a case folder into a real project on disk, with the generated files added. */
function buildCase(kind: "vulnerable" | "safe", name: string): string {
  const caseDir = join(FIXTURES, kind, name);
  const files: Record<string, string | Buffer> = {};
  for (const abs of walkFiles(caseDir)) {
    files[relative(caseDir, abs).split(sep).join("/")] = readFileSync(abs, "utf8");
  }
  Object.assign(files, GENERATED[`${kind}/${name}`] ?? {});
  return makeProject(files);
}

const ids = (findings: { ruleId: string }[]): string[] => [...new Set(findings.map((f) => f.ruleId))].sort();

describe("fixture corpus", () => {
  const vulnerable = Object.entries(expected.vulnerable);
  const safe = Object.entries(expected.safe);

  it("has a folder for every case in expected.json, and the other way round", () => {
    for (const kind of ["vulnerable", "safe"] as const) {
      const onDisk = readdirSync(join(FIXTURES, kind)).sort();
      expect(onDisk).toEqual(Object.keys(expected[kind]).sort());
    }
  });

  it.each(vulnerable)("vulnerable/%s produces exactly %j", async (name, rules) => {
    const result = await scan(buildCase("vulnerable", name));
    expect(ids(result.findings)).toEqual([...rules].sort());
    expect(result.skipped).toEqual([]);
  });

  it.each(safe)("safe/%s produces no findings", async (name, rules) => {
    const result = await scan(buildCase("safe", name));
    expect(ids(result.findings)).toEqual([...rules].sort());
    expect(result.skipped).toEqual([]);
  });

  it("reports detection and false positive counts", async () => {
    let detected = 0;
    let missedOrExtra = 0;
    for (const [name, rules] of vulnerable) {
      const result = await scan(buildCase("vulnerable", name));
      const got = ids(result.findings);
      if (JSON.stringify(got) === JSON.stringify([...rules].sort())) detected++;
      else missedOrExtra++;
    }
    let falsePositives = 0;
    let safeFindings = 0;
    for (const [name] of safe) {
      const result = await scan(buildCase("safe", name));
      if (result.findings.length > 0) falsePositives++;
      safeFindings += result.findings.length;
    }
    console.log(
      `corpus: detected ${detected}/${vulnerable.length} vulnerable cases (${missedOrExtra} wrong), ` +
        `false positives in ${falsePositives}/${safe.length} safe cases (${safeFindings} findings)`,
    );
    expect(detected).toBe(vulnerable.length);
    expect(falsePositives).toBe(0);
  });
});
