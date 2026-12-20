import type { Finding, Severity } from "../types.js";
import { SEVERITIES, SEVERITY_RANK } from "../types.js";

export type SeverityCounts = Record<Severity, number> & { total: number };

/** Count findings per severity. */
export function countBySeverity(findings: readonly Finding[]): SeverityCounts {
  const counts: SeverityCounts = { critical: 0, high: 0, medium: 0, low: 0, total: findings.length };
  for (const finding of findings) counts[finding.severity]++;
  return counts;
}

/** "2 critical · 1 high · 0 medium · 0 low" */
export function formatCounts(counts: SeverityCounts): string {
  return SEVERITIES.map((s) => `${counts[s]} ${s}`).join(" · ");
}

/** One-line verdict shown under the summary. */
export function verdict(counts: SeverityCounts): string {
  if (counts.critical > 0) return "Not safe to ship yet. Fix the critical ones first.";
  if (counts.high > 0) return "Not safe to ship yet. Fix the high ones before you go live.";
  if (counts.medium > 0) return "Nothing critical. Have a look at the medium ones before you ship.";
  return "Only low-risk tidy-ups left. Fix them when you have a minute.";
}

/** True when any finding is at or above the given severity. */
export function hasAtOrAbove(findings: readonly Finding[], threshold: Severity): boolean {
  return findings.some((f) => SEVERITY_RANK[f.severity] <= SEVERITY_RANK[threshold]);
}

/** Group findings that share a rule and severity, keeping the existing (sorted) order. */
export function groupFindings(
  findings: readonly Finding[],
): { ruleId: string; severity: Severity; items: Finding[] }[] {
  const groups: { ruleId: string; severity: Severity; items: Finding[] }[] = [];
  const byKey = new Map<string, { ruleId: string; severity: Severity; items: Finding[] }>();
  for (const finding of findings) {
    const key = `${finding.ruleId}|${finding.severity}`;
    let group = byKey.get(key);
    if (!group) {
      group = { ruleId: finding.ruleId, severity: finding.severity, items: [] };
      byKey.set(key, group);
      groups.push(group);
    }
    group.items.push(finding);
  }
  return groups;
}

/** "src/app.ts:12" or just "src/app.ts" when there is no line. */
export function location(finding: Finding): string {
  return finding.line ? `${finding.file}:${finding.line}` : finding.file;
}

/** First sentence of a paragraph. */
export function firstSentence(text: string): string {
  const parts = text.split(/(?<=[.!?]["')]?)\s+(?=[A-Z"])/);
  return (parts[0] ?? text).trim();
}

/** First line of a multi-line string. */
export function firstLine(text: string): string {
  return (text.split("\n")[0] ?? text).trim();
}
