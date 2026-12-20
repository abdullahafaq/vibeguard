import { ALL_RULES } from "../rules/index.js";
import type { ScanResult, Severity } from "../types.js";
import { VERSION } from "../version.js";
import { describeSkipped, skippedFiles } from "./summary.js";

/**
 * SARIF 2.1.0, the format GitHub code scanning understands. Upload it with
 * github/codeql-action/upload-sarif and findings show up in the Security tab and on pull requests.
 */

const SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json";
const INFORMATION_URI = "https://github.com/abdullahafaq/vibepatrol";

type SarifLevel = "error" | "warning" | "note";

const LEVEL: Record<Severity, SarifLevel> = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
};

/** GitHub uses this 0 to 10 score to label alerts as critical, high, medium or low. */
const SECURITY_SEVERITY: Record<Severity, string> = {
  critical: "9.5",
  high: "7.5",
  medium: "5.0",
  low: "2.0",
};

/** "Secret key hardcoded in code" -> "SecretKeyHardcodedInCode" */
function pascalCase(text: string): string {
  return text
    .replace(/[^A-Za-z0-9]+/g, " ")
    .trim()
    .split(" ")
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join("");
}

/** Encode a relative posix path as a URI reference (spaces and other specials escaped). */
function toUri(relPath: string): string {
  return relPath.split("/").map(encodeURIComponent).join("/");
}

export function toSarif(result: ScanResult): Record<string, unknown> {
  const ruleIndex = new Map(ALL_RULES.map((rule, i) => [rule.id, i]));

  const rules = ALL_RULES.map((rule) => ({
    id: rule.id,
    name: pascalCase(rule.title),
    shortDescription: { text: rule.title },
    fullDescription: { text: rule.summary },
    help: {
      text: `${rule.why}\n\n${rule.fix}${rule.docs ? `\n\nDocs: ${rule.docs}` : ""}`,
      markdown: `${rule.why}\n\n\`\`\`text\n${rule.fix}\n\`\`\`${rule.docs ? `\n\n[Docs](${rule.docs})` : ""}`,
    },
    ...(rule.docs ? { helpUri: rule.docs } : {}),
    defaultConfiguration: { level: LEVEL[rule.severity] },
    properties: {
      tags: ["security", rule.category],
      precision: "high",
      "security-severity": SECURITY_SEVERITY[rule.severity],
    },
  }));

  const results = result.findings.map((finding) => {
    const region: Record<string, number> = {};
    if (finding.line) region.startLine = finding.line;
    if (finding.line && finding.column) region.startColumn = finding.column;
    return {
      ruleId: finding.ruleId,
      ruleIndex: ruleIndex.get(finding.ruleId) ?? 0,
      level: LEVEL[finding.severity],
      message: { text: finding.message },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: toUri(finding.file), uriBaseId: "%SRCROOT%" },
            ...(finding.line ? { region } : {}),
          },
        },
      ],
      ...(finding.fingerprint ? { partialFingerprints: { "vibepatrol/v1": finding.fingerprint } } : {}),
      properties: { severity: finding.severity },
    };
  });

  return {
    $schema: SARIF_SCHEMA,
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "vibepatrol",
            version: VERSION,
            semanticVersion: VERSION,
            informationUri: INFORMATION_URI,
            rules,
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            toolExecutionNotifications: skippedFiles(result).map((skip) => ({
              level: "warning",
              message: {
                text: `Not fully checked, so the scan is incomplete. ${describeSkipped(skip)}.`,
              },
              locations: [
                { physicalLocation: { artifactLocation: { uri: toUri(skip.file), uriBaseId: "%SRCROOT%" } } },
              ],
            })),
          },
        ],
        columnKind: "utf16CodeUnits",
        results,
      },
    ],
  };
}

export function renderSarif(result: ScanResult): string {
  return `${JSON.stringify(toSarif(result), null, 2)}\n`;
}
