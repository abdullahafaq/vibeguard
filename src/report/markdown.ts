import { getRule } from "../rules/index.js";
import type { ScanResult } from "../types.js";
import {
  countBySeverity,
  describeSkipped,
  formatCounts,
  INCOMPLETE_ADVICE,
  incompleteHeadline,
  location,
  MAX_SKIPPED_SHOWN,
  skippedFiles,
  verdict,
} from "./summary.js";

/** Escape text for a Markdown table cell. */
function cell(text: string): string {
  return text.replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

/** Wrap text in backticks, using a longer fence if the text itself contains backticks. */
function code(text: string): string {
  const fence = text.includes("`") ? "``" : "`";
  const pad = text.startsWith("`") || text.endsWith("`") ? " " : "";
  return `${fence}${pad}${text}${pad}${fence}`;
}

/** A Markdown report, made for pull request comments and CI job summaries. */
export function renderMarkdown(result: ScanResult): string {
  const counts = countBySeverity(result.findings);
  const files = `${result.filesScanned} ${result.filesScanned === 1 ? "file" : "files"}`;
  const out: string[] = ["## vibepatrol report", ""];

  const skipped = skippedFiles(result);
  const warning = (): string[] => {
    if (skipped.length === 0) return [];
    const lines = [`> **Warning: ${incompleteHeadline(skipped.length)}**`, ">"];
    for (const file of skipped.slice(0, MAX_SKIPPED_SHOWN)) lines.push(`> - ${cell(describeSkipped(file))}`);
    if (skipped.length > MAX_SKIPPED_SHOWN) {
      lines.push(`> - ...and ${skipped.length - MAX_SKIPPED_SHOWN} more`);
    }
    lines.push(">", `> ${INCOMPLETE_ADVICE}`, "");
    return lines;
  };

  if (result.findings.length === 0) {
    if (skipped.length > 0) {
      out.push(`No issues found in the ${files} that were checked.`, "", ...warning());
      return `${out.join("\n")}\n`;
    }
    out.push(`No issues found in ${files}.`, "");
    out.push("A clean scan is a good sign, not a full security review.", "");
    return `${out.join("\n")}\n`;
  }

  out.push(`**${formatCounts(counts)}** in ${files}. ${verdict(counts)}`, "");
  out.push(...warning());
  out.push("| Severity | Rule | Where | What vibepatrol found |");
  out.push("| --- | --- | --- | --- |");
  for (const f of result.findings) {
    const title = getRule(f.ruleId)?.title ?? f.ruleId;
    out.push(
      `| ${f.severity.toUpperCase()} | ${f.ruleId} ${cell(title)} | ${cell(code(location(f)))} | ${cell(f.message)} |`,
    );
  }
  out.push("");
  out.push("### How to fix", "");

  const ruleIds = [...new Set(result.findings.map((f) => f.ruleId))];
  for (const id of ruleIds) {
    const rule = getRule(id);
    if (!rule) continue;
    out.push("<details>");
    out.push(`<summary><strong>${rule.id}</strong> ${rule.title}</summary>`, "");
    out.push(`**Why it matters:** ${rule.why}`, "");
    out.push("```text", rule.fix, "```", "");
    if (rule.docs) out.push(`Docs: ${rule.docs}`, "");
    out.push("</details>", "");
  }

  out.push(
    `<sub>Run ${code("npx vibepatrol explain <RULE_ID>")} for the full walkthrough of any rule.</sub>`,
    "",
  );
  return `${out.join("\n")}\n`;
}
