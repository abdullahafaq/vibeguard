import { getRule } from "../rules/index.js";
import type { ScanResult, Severity, SkippedFile } from "../types.js";
import { VERSION } from "../version.js";
import { countBySeverity, skippedFiles } from "./summary.js";

export interface JsonFinding {
  ruleId: string;
  severity: Severity;
  title: string;
  file: string;
  line: number | null;
  column: number | null;
  message: string;
  snippet: string | null;
  why: string | null;
  fix: string | null;
  docs: string | null;
  fingerprint: string | null;
}

export interface JsonReport {
  tool: "vibepatrol";
  version: string;
  root: string;
  filesScanned: number;
  durationMs: number;
  summary: Record<Severity, number> & { total: number };
  /** False when some files could not be fully checked, so a clean result is not an all-clear. */
  complete: boolean;
  /** Files that could not be fully checked. Empty when the scan covered everything. */
  skipped: SkippedFile[];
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
    complete: skippedFiles(result).length === 0,
    skipped: skippedFiles(result).map((s) => ({ ...s })),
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
        why: rule?.why ?? null,
        fix: rule?.fix ?? null,
        docs: rule?.docs ?? null,
        fingerprint: f.fingerprint ?? null,
      };
    }),
  };
}

/** Render the JSON report, pretty-printed with a trailing newline. */
export function renderJson(result: ScanResult): string {
  return `${JSON.stringify(toJsonReport(result), null, 2)}\n`;
}
