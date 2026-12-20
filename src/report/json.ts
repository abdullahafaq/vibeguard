import { getRule } from "../rules/index.js";
import type { ScanResult, Severity } from "../types.js";
import { VERSION } from "../version.js";
import { countBySeverity } from "./summary.js";

export interface JsonFinding {
  ruleId: string;
  severity: Severity;
  title: string;
  file: string;
  line: number | null;
  column: number | null;
  message: string;
  snippet: string | null;
  docs: string | null;
}

export interface JsonReport {
  tool: "vibepatrol";
  version: string;
  root: string;
  filesScanned: number;
  durationMs: number;
  summary: Record<Severity, number> & { total: number };
  findings: JsonFinding[];
}

/** Build the JSON report object. Keys are always present and always in the same order. */
export function toJsonReport(result: ScanResult): JsonReport {
  const counts = countBySeverity(result.findings);
  return {
    tool: "vibepatrol",
    version: VERSION,
    root: result.root,
    filesScanned: result.filesScanned,
    durationMs: result.durationMs,
    summary: {
      critical: counts.critical,
      high: counts.high,
      medium: counts.medium,
      low: counts.low,
      total: counts.total,
    },
    findings: result.findings.map((f) => {
      const rule = getRule(f.ruleId);
      return {
        ruleId: f.ruleId,
        severity: f.severity,
        title: rule?.title ?? f.ruleId,
        file: f.file,
        line: f.line ?? null,
        column: f.column ?? null,
        message: f.message,
        snippet: f.snippet ?? null,
        docs: rule?.docs ?? null,
      };
    }),
  };
}

/** Render the JSON report, pretty-printed with a trailing newline. */
export function renderJson(result: ScanResult): string {
  return `${JSON.stringify(toJsonReport(result), null, 2)}\n`;
}
