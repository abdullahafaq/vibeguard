import { describe, expect, it } from "vitest";
import { findingsFor, makeProject } from "./helpers.js";

describe("VP007 Firebase rules let anyone read or write", () => {
  it("flags Firestore rules that allow everything", async () => {
    const root = makeProject({
      "firestore.rules": [
        "rules_version = '2';",
        "service cloud.firestore {",
        "  match /databases/{database}/documents {",
        "    match /{document=**} {",
        "      allow read, write: if true;",
        "    }",
        "  }",
        "}",
      ].join("\n"),
    });
    const findings = await findingsFor(root, "VP007");
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      severity: "critical",
      line: 5,
      message: "Firestore rules let anyone read and write",
    });
  });

  it("flags rules with no condition, test-mode date rules and open Realtime Database rules", async () => {
    const root = makeProject({
      "storage.rules": "service firebase.storage {\n  match /b/{bucket}/o {\n    allow write;\n  }\n}\n",
      "firebase/firestore.rules":
        "match /{document=**} {\n  allow read, write: if request.time < timestamp.date(2025, 1, 1);\n}\n",
      "database.rules.json": '{\n  "rules": {\n    ".read": true,\n    ".write": "true"\n  }\n}\n',
    });
    const messages = (await findingsFor(root, "VP007")).map((f) => `${f.file}: ${f.message}`);
    expect(messages).toEqual([
      "database.rules.json: Realtime Database rules let anyone read this data",
      "database.rules.json: Realtime Database rules let anyone write this data",
      "firebase/firestore.rules: Firestore rules let anyone read and write (test mode rules, open until a date)",
      "storage.rules: Storage rules let anyone write",
    ]);
  });

  it("does not flag rules that check who the user is", async () => {
    const root = makeProject({
      "firestore.rules": [
        "match /users/{userId} {",
        "  allow read, write: if request.auth != null && request.auth.uid == userId;",
        "  allow delete: if false;",
        "}",
      ].join("\n"),
      "database.rules.json": '{ "rules": { ".read": "auth != null", ".write": false } }\n',
    });
    expect(await findingsFor(root, "VP007")).toEqual([]);
  });
});
