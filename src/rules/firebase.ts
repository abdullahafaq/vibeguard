import { basename } from "node:path";
import type { Finding, Rule } from "../types.js";
import { adjustForDocs, blankComments, findingAt, LineIndex, matchAll } from "./util.js";

// ---------------------------------------------------------------------------------------------
// VP007: Firebase rules let anyone read or write
// ---------------------------------------------------------------------------------------------

/** `allow read, write: if true;` and friends. */
const ALLOW_IF_TRUE = /\ballow\s+([a-z]+(?:\s*,\s*[a-z]+)*)\s*:\s*if\s+true\s*;/g;
/** `allow read, write;` with no condition at all. */
const ALLOW_NO_CONDITION = /\ballow\s+([a-z]+(?:\s*,\s*[a-z]+)*)\s*;/g;
/** Firebase "test mode": open to everyone until a date. */
const ALLOW_UNTIL_DATE =
  /\ballow\s+([a-z]+(?:\s*,\s*[a-z]+)*)\s*:\s*if\s+request\.time\s*<\s*timestamp\.date\s*\(/g;
/** Realtime Database: `".read": true` or `".write": "true"`. */
const RTDB_OPEN = /"\.(read|write)"\s*:\s*(?:true|"true")/g;

function describe(ops: string): string {
  const list = ops.split(/\s*,\s*/).map((op) => op.trim());
  const reads = list.some((op) => op === "read" || op === "get" || op === "list");
  const writes = list.some((op) => ["write", "create", "update", "delete"].includes(op));
  if (reads && writes) return "read and write";
  if (writes) return "write";
  return "read";
}

const vp007: Rule = {
  id: "VP007",
  title: "Firebase rules let anyone read or write",
  severity: "critical",
  category: "database",
  summary: "Your Firestore, Storage or Realtime Database rules allow anyone on the internet in.",
  why:
    "Firebase apps talk to the database straight from the browser, so security rules are the only lock " +
    "on the door. A rule like `if true` means anyone with your project id (which is public) can read all " +
    'your users\' data, overwrite it or delete it. The "test mode" rules Firebase suggests at setup do ' +
    "the same until their date runs out.",
  fix: [
    "Replace open rules with rules that check who the user is.",
    "",
    "1. For Firestore, let each user touch only their own documents:",
    "     match /users/{userId} {",
    "       allow read, write: if request.auth != null && request.auth.uid == userId;",
    "     }",
    '2. Start from "deny everything" and open up only what your app needs.',
    "3. Deploy the rules: firebase deploy --only firestore:rules (or storage, or database).",
    "4. Use the Rules Playground in the Firebase console to test them before you ship.",
  ].join("\n"),
  docs: "https://firebase.google.com/docs/rules/insecure-rules",
  check(ctx) {
    const findings: Finding[] = [];
    for (const file of ctx.files) {
      const name = basename(file.relPath).toLowerCase();
      const isRulesFile = name === "firestore.rules" || name === "storage.rules" || name.endsWith(".rules");
      const isRtdb = name === "database.rules.json";
      if (!isRulesFile && !isRtdb) continue;
      const raw = ctx.readFile(file.relPath);
      if (!raw) continue;
      const index = new LineIndex(raw);
      // A commented-out rule is not a live rule. Realtime Database rules are JSON and have no comments.
      const text = isRtdb ? raw : blankComments(raw, "c");
      const product = name.startsWith("storage")
        ? "Storage"
        : isRtdb
          ? "Realtime Database"
          : name.startsWith("firestore")
            ? "Firestore"
            : "Firebase";

      if (isRtdb) {
        for (const match of matchAll(RTDB_OPEN, text)) {
          const op = match[1] === "write" ? "write" : "read";
          const { severity, message } = adjustForDocs(
            file.relPath,
            "critical",
            `${product} rules let anyone ${op} this data`,
          );
          findings.push(findingAt("VP007", severity, file.relPath, index, match.index, message));
        }
        continue;
      }

      const emit = (regex: RegExp, suffix: string): void => {
        for (const match of matchAll(regex, text)) {
          const ops = describe(match[1] ?? "");
          const { severity, message } = adjustForDocs(
            file.relPath,
            "critical",
            `${product} rules let anyone ${ops}${suffix}`,
          );
          findings.push(findingAt("VP007", severity, file.relPath, index, match.index, message));
        }
      };
      emit(ALLOW_IF_TRUE, "");
      emit(ALLOW_NO_CONDITION, "");
      emit(ALLOW_UNTIL_DATE, " (test mode rules, open until a date)");
    }
    return findings;
  },
};

export const firebaseRules: Rule[] = [vp007];
