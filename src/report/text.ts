import { getRule } from "../rules/index.js";
import type { ScanResult, Severity } from "../types.js";
import { VERSION } from "../version.js";
import {
  countBySeverity,
  describeSkipped,
  firstLine,
  firstSentence,
  formatCounts,
  groupFindings,
  INCOMPLETE_ADVICE,
  incompleteHeadline,
  location,
  MAX_SKIPPED_SHOWN,
  skippedFiles,
  verdict,
} from "./summary.js";

export interface TextReportOptions {
  /** Use ANSI colours. The CLI turns this off for pipes, files, NO_COLOR and --no-color. */
  color: boolean;
  /** Only print findings and the summary line. */
  quiet?: boolean;
  /** How to show the scanned folder in the header, e.g. "./my-app". */
  displayPath?: string;
  /** Wrap long lines at this width. */
  width?: number;
}

/** Most locations shown per rule before we say "and N more". */
const MAX_LOCATIONS = 25;

export interface Palette {
  bold(text: string): string;
  dim(text: string): string;
  red(text: string): string;
  yellow(text: string): string;
  blue(text: string): string;
  green(text: string): string;
  cyan(text: string): string;
}

/** ANSI colours, or plain pass-through when colour is off. */
export function createPalette(enabled: boolean): Palette {
  const wrap =
    (open: number, close: number) =>
    (text: string): string =>
      enabled ? `\u001b[${open}m${text}\u001b[${close}m` : text;
  return {
    bold: wrap(1, 22),
    dim: wrap(2, 22),
    red: wrap(31, 39),
    yellow: wrap(33, 39),
    blue: wrap(34, 39),
    green: wrap(32, 39),
    cyan: wrap(36, 39),
  };
}

const SYMBOL: Record<Severity, string> = { critical: "✖", high: "▲", medium: "●", low: "○" };

/** The coloured "✖ CRITICAL" badge, padded so titles line up. */
export function severityBadge(severity: Severity, c: Palette): string {
  const label = `${SYMBOL[severity]} ${severity.toUpperCase().padEnd(8)}`;
  switch (severity) {
    case "critical":
      return c.bold(c.red(label));
    case "high":
      return c.red(label);
    case "medium":
      return c.yellow(label);
    default:
      return c.blue(label);
  }
}

/** Word-wrap `text` so no line is wider than `width`, indenting continuation lines. */
export function wrap(text: string, width: number, indent: number): string[] {
  const words = text.split(/\s+/).filter(Boolean);
  const lines: string[] = [];
  let current = "";
  const room = Math.max(20, width - indent);
  for (const word of words) {
    if (current && current.length + 1 + word.length > room) {
      lines.push(current);
      current = word;
    } else {
      current = current ? `${current} ${word}` : word;
    }
  }
  if (current) lines.push(current);
  return lines;
}

function formatDuration(ms: number): string {
  return `${(ms / 1000).toFixed(2)}s`;
}

/** Render a scan result for the terminal. */
export function renderText(result: ScanResult, options: TextReportOptions): string {
  const c = createPalette(options.color);
  const width = Math.min(Math.max(options.width ?? 100, 60), 120);
  const quiet = options.quiet ?? false;
  const out: string[] = [];
  const counts = countBySeverity(result.findings);
  const files = `${result.filesScanned} ${result.filesScanned === 1 ? "file" : "files"}`;

  if (!quiet) {
    out.push("");
    out.push(`  ${c.bold("vibepatrol")} ${c.dim(VERSION)}  scanning ${options.displayPath ?? result.root}`);
    out.push("");
  }

  const skipped = skippedFiles(result);
  const warning = (): string[] => {
    if (skipped.length === 0) return [];
    const lines = [`  ${c.bold(c.yellow(`⚠ ${incompleteHeadline(skipped.length)}`))}`];
    for (const file of skipped.slice(0, MAX_SKIPPED_SHOWN)) lines.push(`    ${describeSkipped(file)}`);
    if (skipped.length > MAX_SKIPPED_SHOWN) {
      lines.push(
        c.dim(`    ...and ${skipped.length - MAX_SKIPPED_SHOWN} more (use --format json to see them all)`),
      );
    }
    lines.push(c.yellow(`  ${INCOMPLETE_ADVICE}`), "");
    return lines;
  };

  if (result.findings.length === 0) {
    if (skipped.length > 0) {
      out.push(`  No issues found in the ${files} that were checked.`, "", ...warning());
      return `${out.join("\n")}\n`;
    }
    out.push(`  ${c.green("✔")} No issues found in ${files}. Nice.`);
    if (!quiet) {
      out.push(c.dim("  A clean scan is a good sign, not a full security review."));
      out.push("");
    }
    return `${out.join("\n")}\n`;
  }

  for (const group of groupFindings(result.findings)) {
    const rule = getRule(group.ruleId);
    const title = rule?.title ?? group.ruleId;
    out.push(`  ${severityBadge(group.severity, c)}  ${c.dim(group.ruleId)}  ${c.bold(title)}`);

    const shown = group.items.slice(0, MAX_LOCATIONS);
    const pad = Math.max(...shown.map((f) => location(f).length));
    for (const finding of shown) {
      out.push(`    ${c.cyan(location(finding).padEnd(pad))}   ${finding.message}`);
      if (!quiet && finding.snippet) out.push(`    ${c.dim(`> ${finding.snippet}`)}`);
    }
    if (group.items.length > shown.length) {
      out.push(
        c.dim(`    ...and ${group.items.length - shown.length} more (use --format json to see them all)`),
      );
    }

    if (!quiet && rule) {
      const why = wrap(firstSentence(rule.why), width, 9);
      out.push(`    ${c.bold("Why")}  ${why[0] ?? ""}`);
      for (const line of why.slice(1)) out.push(`         ${line}`);
      const fix = wrap(firstLine(rule.fix), width, 9);
      out.push(`    ${c.bold("Fix")}  ${fix[0] ?? ""}`);
      for (const line of fix.slice(1)) out.push(`         ${line}`);
      out.push(c.dim(`         Run \`vibepatrol explain ${rule.id}\` for the full walkthrough.`));
    }
    out.push("");
  }

  out.push(...warning());
  if (!quiet) out.push(c.dim(`  ${"─".repeat(42)}`));
  const countLine = formatCounts(counts);
  out.push(`  ${c.bold(countLine)}   in ${files} (${formatDuration(result.durationMs)})`);
  if (!quiet) {
    const message = verdict(counts);
    out.push(`  ${counts.critical > 0 || counts.high > 0 ? c.red(message) : c.yellow(message)}`);
    out.push("");
  }
  return `${out.join("\n")}\n`;
}
