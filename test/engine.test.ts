import { chmodSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { decodeText, MAX_SECRET_FILE_BYTES, sniffBytes } from "../src/files.js";
import { blankComments, looksLikeLiveKey, shannonEntropy } from "../src/rules/util.js";
import { fingerprintOf, scan } from "../src/scan.js";
import { fakeToken, findingsFor, gitInit, hasGit, makeProject } from "./helpers.js";

const anthropicKey = (seed = 5): string => `${"sk-"}${"ant-"}api03-${fakeToken(64, seed)}3f2a`;
const utf16le = (text: string): Buffer =>
  Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(text, "utf16le")]);
const utf16be = (text: string): Buffer => {
  const body = Buffer.from(text, "utf16le");
  body.swap16();
  return Buffer.concat([Buffer.from([0xfe, 0xff]), body]);
};

describe("encodings", () => {
  it("decodes UTF-8 with a BOM and UTF-16 in both byte orders", () => {
    expect(decodeText(Buffer.from("\ufeffhello", "utf8"))).toBe("hello");
    expect(decodeText(utf16le("key=1\r\n"))).toBe("key=1\r\n");
    expect(decodeText(utf16be("key=1\n"))).toBe("key=1\n");
  });

  it("tells UTF-16 with a BOM from binary data and from encodings it cannot read", () => {
    expect(sniffBytes(utf16le("abc")).kind).toBe("text");
    expect(sniffBytes(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0, 0, 1, 2])).kind).toBe("binary");
    expect(sniffBytes(Buffer.from([0xff, 0xfe, 0, 0, 0x61, 0, 0, 0])).kind).toBe("unsupported-encoding");
  });

  it("detects UTF-16 without a BOM in both byte orders and decodes it", () => {
    const le = Buffer.from("KEY=value123\n", "utf16le");
    const be = Buffer.from(le);
    be.swap16();
    expect(sniffBytes(le)).toEqual({ kind: "text", encoding: "utf16le", bom: false });
    expect(sniffBytes(be)).toEqual({ kind: "text", encoding: "utf16be", bom: false });
    expect(decodeText(le)).toBe("KEY=value123\n");
    expect(decodeText(be)).toBe("KEY=value123\n");
  });

  it("finds a key in UTF-16 files that have no BOM", async () => {
    const be = Buffer.from(`KEY=${anthropicKey(21)}\n`, "utf16le");
    be.swap16();
    const root = makeProject({
      "le-nobom.txt": Buffer.from(`KEY=${anthropicKey(19)}\r\n`, "utf16le"),
      "be-nobom.txt": be,
    });
    const result = await scan(root);
    expect(result.findings.map((f) => `${f.ruleId}:${f.file}`).sort()).toEqual([
      "VP001:be-nobom.txt",
      "VP001:le-nobom.txt",
    ]);
    expect(result.skipped).toEqual([]);
  });

  it("finds a key in a UTF-16 LE file and in a UTF-16 BE file, and counts them as scanned", async () => {
    const root = makeProject({
      "le.txt": utf16le(`KEY=${anthropicKey(5)}\r\n`),
      "be.txt": utf16be(`KEY=${anthropicKey(9)}\n`),
    });
    const result = await scan(root);
    expect(result.findings.map((f) => `${f.ruleId}:${f.file}`).sort()).toEqual([
      "VP001:be.txt",
      "VP001:le.txt",
    ]);
    expect(result.filesScanned).toBe(2);
    expect(result.skipped).toEqual([]);
  });

  it("reports UTF-32 files as skipped instead of passing them", async () => {
    const root = makeProject({
      "utf32.txt": Buffer.from([0xff, 0xfe, 0, 0, 0x6b, 0, 0, 0, 0x65, 0, 0, 0, 0x79, 0, 0, 0]),
      "ok.ts": "export const a = 1;\n",
    });
    const result = await scan(root);
    expect(result.skipped.map((s) => [s.file, s.reason])).toEqual([["utf32.txt", "unsupported-encoding"]]);
    expect(result.filesScanned).toBe(1);
  });
});

describe("large, unreadable and binary files", () => {
  it("still scans a file over 1 MB for secrets, but other rules keep the 1 MB limit", async () => {
    const filler = "var a = 1; // padding to make the file big\n".repeat(30_000);
    const root = makeProject({
      "public/bundle.js": `${filler}const k = "${anthropicKey(13)}";\napp.use(cors§());\n`,
    });
    const result = await scan(root);
    expect(result.findings.map((f) => f.ruleId)).toEqual(["VP001"]);
    expect(result.filesScanned).toBe(1);
    expect(result.skipped).toEqual([]);
  });

  it("lists text files over 20 MB as skipped, with their size", async () => {
    const big = "a".repeat(MAX_SECRET_FILE_BYTES + 10);
    const root = makeProject({ "dump.sql": big, "video.mp4": Buffer.alloc(MAX_SECRET_FILE_BYTES + 10, 1) });
    const result = await scan(root);
    expect(result.skipped).toEqual([
      { file: "dump.sql", reason: "too-large", size: MAX_SECRET_FILE_BYTES + 10 },
    ]);
    expect(result.filesScanned).toBe(0);
  });

  it.skipIf(process.platform === "win32" || process.getuid?.() === 0)(
    "lists files it cannot open as unreadable",
    async () => {
      const root = makeProject({ "locked.env.json": '{"a":1}\n', "fine.ts": "export const a = 1;\n" });
      chmodSync(`${root}/locked.env.json`, 0o000);
      const result = await scan(root);
      expect(result.skipped.map((s) => [s.file, s.reason])).toEqual([["locked.env.json", "unreadable"]]);
      expect(result.filesScanned).toBe(1);
    },
  );

  it.skipIf(process.platform === "win32" || process.getuid?.() === 0)(
    "lists an unreadable scan root as skipped, never as a clean empty scan",
    async () => {
      const root = makeProject({ "a.ts": "export const a = 1;\n" });
      chmodSync(root, 0o000);
      try {
        const result = await scan(root);
        expect(result.skipped.map((s) => [s.file, s.reason])).toEqual([[".", "unreadable"]]);
      } finally {
        chmodSync(root, 0o755);
      }
    },
  );

  it("never lists normal binaries, known or unknown, as skipped", async () => {
    const root = makeProject({
      "logo.png": Buffer.from([0x89, 0x50, 0x4e, 0x47, 0, 1, 2, 3]),
      "font.woff2": Buffer.from([0x77, 0x4f, 0x46, 0x32, 0, 1]),
      "blob.dat": Buffer.from([1, 2, 0, 3, 0, 9, 9, 9]),
      "main.ts": "export const a = 1;\n",
    });
    const result = await scan(root);
    expect(result.skipped).toEqual([]);
    expect(result.filesScanned).toBe(1);
  });
});

describe("files without an extension and notebooks", () => {
  it("scans Dockerfile, Makefile, Procfile and any extensionless text file for secrets", async () => {
    const key = anthropicKey(5);
    const root = makeProject({
      Dockerfile: `FROM node:20\nENV KEY=${key}\n`,
      Makefile: `deploy:\n\tcurl -H "x-api-key: ${key}" https://example.com\n`,
      Procfile: `web: KEY=${key} node server.js\n`,
      "scripts/deploy": `#!/bin/sh\nexport KEY=${key}\n`,
      ".envrc": `export KEY=${key}\n`,
    });
    const files = (await findingsFor(root, "VP001")).map((f) => f.file).sort();
    expect(files).toEqual([".envrc", "Dockerfile", "Makefile", "Procfile", "scripts/deploy"]);
  });

  it("scans Jupyter notebooks, which are JSON text", async () => {
    const nb = JSON.stringify({ cells: [{ cell_type: "code", source: [`key = "${anthropicKey(5)}"`] }] });
    const root = makeProject({ "analysis.ipynb": nb });
    const findings = await findingsFor(root, "VP001");
    expect(findings).toHaveLength(1);
    expect(findings[0]?.file).toBe("analysis.ipynb");
  });
});

describe("fingerprints", () => {
  it("are 32 hex characters, stable when the line moves, and different per file and rule", async () => {
    const line = `const k = "${anthropicKey(5)}";\n`;
    const a = makeProject({ "src/a.ts": line });
    const b = makeProject({ "src/a.ts": `// moved down\n\n\n${line}` });
    const c = makeProject({ "src/b.ts": line });
    const [fa] = (await scan(a)).findings;
    const [fb] = (await scan(b)).findings;
    const [fc] = (await scan(c)).findings;
    expect(fa?.fingerprint).toMatch(/^[0-9a-f]{32}$/);
    expect(fb?.line).not.toBe(fa?.line);
    expect(fb?.fingerprint).toBe(fa?.fingerprint);
    expect(fc?.fingerprint).not.toBe(fa?.fingerprint);
    expect(fingerprintOf({ ruleId: "VP002", file: "src/a.ts", snippet: fa?.snippet, message: "" })).not.toBe(
      fa?.fingerprint,
    );
  });

  it("ignores whitespace changes and gives repeated identical alerts distinct ids", async () => {
    const key = anthropicKey(5);
    const root = makeProject({ "a.ts": `const k = "${key}";\n\nconst   k   =   "${key}";\n` });
    const findings = (await scan(root)).findings;
    expect(findings).toHaveLength(2);
    expect(new Set(findings.map((f) => f.fingerprint)).size).toBe(2);
  });
});

describe("comments", () => {
  it("blankComments keeps offsets and leaves strings alone", () => {
    const text = 'const u = "http://x"; // note\n/* a\nb */ const z = 1;\n';
    const out = blankComments(text, "c");
    expect(out.length).toBe(text.length);
    expect(out).toContain('"http://x"');
    expect(out).not.toContain("note");
    expect(out.split("\n").length).toBe(text.split("\n").length);
    expect(blankComments("select 1; -- drop\nselect '--x';", "sql")).toBe(
      `select 1;${" ".repeat(8)}\nselect '--x';`,
    );
  });

  it("does not report VP006 for comments or a list of role names, but does for real usage", async () => {
    const root = makeProject({
      "components/A.tsx": [
        '"use client";',
        "// users with role service_role bypass RLS",
        "const roles = ['anon', 'authenticated', 'service_role'];",
        "/* SUPABASE_SERVICE_ROLE_KEY is for servers */",
      ].join("\n"),
      "components/B.tsx":
        '"use client";\nconst c = createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY);\n',
      "components/C.tsx": '"use client";\nconst c = createClient(url, serviceRoleKey);\n',
    });
    const findings = await findingsFor(root, "VP006");
    expect(findings.map((f) => f.file).sort()).toEqual(["components/B.tsx", "components/C.tsx"]);
  });

  it("does not report VP007 for a commented-out open rule", async () => {
    const root = makeProject({
      "firestore.rules":
        "service cloud.firestore {\n  // allow read, write: if true;\n  /* allow write: if true; */\n}\n",
      "storage.rules": "service firebase.storage {\n  allow read: if true;\n}\n",
    });
    const findings = await findingsFor(root, "VP007");
    expect(findings.map((f) => f.file)).toEqual(["storage.rules"]);
  });

  it("ignores commented-out code for the web rules", async () => {
    const root = makeProject({
      "server/a.js": [
        "// db.query(`sele§ct * from t where id = ${id}`);",
        "// app.use(cors§());",
        "/* ev§al(userInput); */",
        "// jwt.si§gn(payload, 'secret');",
      ].join("\n"),
    });
    const result = await scan(root);
    expect(result.findings).toEqual([]);
  });
});

describe("documentation and examples", () => {
  const fakeDocKey = `${"sk-"}${"ant-"}api03-abcd1234efgh5678ijkl9012`;

  it("lowers an invented key in a README to medium and says so", async () => {
    const root = makeProject({ "README.md": `Try it:\n\n    KEY=${fakeDocKey}\n` });
    const [finding] = await findingsFor(root, "VP001");
    expect(finding?.severity).toBe("medium");
    expect(finding?.message).toContain("in documentation");
  });

  it("caps a key that looks live at high in Markdown and text docs, and says to rotate it", async () => {
    const root = makeProject({
      "docs/setup.md": `KEY=${anthropicKey(5)}\n`,
      "README.md": `KEY=${anthropicKey(6)}\n`,
      "notes.txt": `KEY=${anthropicKey(7)}\n`,
      "guide.mdx": `KEY=${anthropicKey(8)}\n`,
    });
    const findings = await findingsFor(root, "VP001");
    expect(findings.map((f) => f.file).sort()).toEqual([
      "README.md",
      "docs/setup.md",
      "guide.mdx",
      "notes.txt",
    ]);
    for (const finding of findings) {
      expect(finding.severity).toBe("high");
      expect(finding.message).toContain("found in documentation, rotate it if it is real");
    }
  });

  it("keeps a key that looks live critical in code, even under docs/", async () => {
    const root = makeProject({ "docs/setup.ts": `const k = "${anthropicKey(5)}";\n` });
    const [finding] = await findingsFor(root, "VP001");
    expect(finding?.severity).toBe("critical");
  });

  it("lowers findings in examples/, tests and fixtures, and leaves real code alone", async () => {
    const line = `const k = "${fakeDocKey}";\n`;
    const root = makeProject({
      "examples/app.ts": line,
      "tests/keys.ts": line,
      "src/keys.test.ts": line,
      "fixtures/keys.ts": line,
      "src/keys.ts": line,
    });
    const bySeverity = Object.fromEntries(
      (await findingsFor(root, "VP001")).map((f) => [f.file, f.severity] as const),
    );
    expect(bySeverity).toEqual({
      "examples/app.ts": "medium",
      "tests/keys.ts": "medium",
      "src/keys.test.ts": "medium",
      "fixtures/keys.ts": "medium",
      "src/keys.ts": "critical",
    });
  });

  it("lowers Firebase rules and Supabase policies found in examples", async () => {
    const root = makeProject({
      "examples/firestore.rules": "allow read, write: if true;\n",
      "supabase/docs/schema.sql": "create table public.notes (id int);\n",
    });
    const result = await scan(root);
    const severities = Object.fromEntries(result.findings.map((f) => [f.ruleId, f.severity]));
    expect(severities).toEqual({ VP005: "medium", VP007: "medium" });
    expect(result.findings.every((f) => f.message.includes("in documentation"))).toBe(true);
  });

  it("looksLikeLiveKey wants length, entropy and no sequences or repeats", () => {
    expect(looksLikeLiveKey(fakeToken(40, 3))).toBe(true);
    expect(looksLikeLiveKey("abcdefghijklmnop1234567890")).toBe(false);
    expect(looksLikeLiveKey("a1b2a1b2a1b2a1b2a1b2")).toBe(false);
    expect(looksLikeLiveKey("short")).toBe(false);
    expect(shannonEntropy("aaaa")).toBe(0);
    expect(shannonEntropy("abcd")).toBeCloseTo(2, 5);
  });
});

describe(".gitignore handling (VP003 and VP011)", () => {
  it("does not warn about a missing .gitignore when a parent folder up to the git root has one", async () => {
    const root = makeProject({
      ".git/HEAD": "ref: refs/heads/main\n",
      ".gitignore": "node_modules/\n.env*\n",
      "apps/web/package.json": "{}\n",
      "apps/web/.env.local": "A=1\n",
    });
    const sub = `${root}/apps/web`;
    expect(await findingsFor(sub, "VP011")).toEqual([]);
    expect(await findingsFor(sub, "VP003")).toEqual([]);
  });

  it.skipIf(!hasGit)("does the same inside a real git repository", async () => {
    const root = makeProject({
      ".gitignore": "node_modules/\n.env*\n",
      "apps/web/package.json": "{}\n",
      "apps/web/.env.local": "A=1\n",
    });
    gitInit(root);
    const sub = `${root}/apps/web`;
    expect(await findingsFor(sub, "VP011")).toEqual([]);
    expect(await findingsFor(sub, "VP003")).toEqual([]);
  });

  it("still warns when no .gitignore exists anywhere, and when the parent one is thin", async () => {
    const none = makeProject({ "apps/web/package.json": "{}\n" });
    const [missing] = await findingsFor(`${none}/apps/web`, "VP011");
    expect(missing?.message).toContain("No .gitignore");

    const thin = makeProject({
      ".git/HEAD": "ref: refs/heads/main\n",
      ".gitignore": "dist/\n",
      "apps/web/package.json": "{}\n",
    });
    const messages = (await findingsFor(`${thin}/apps/web`, "VP011")).map((f) => f.message);
    expect(messages).toEqual([
      ".gitignore does not cover node_modules",
      ".gitignore does not cover .env files",
    ]);
  });

  it("respects nested .gitignore files inside the project", async () => {
    const covered = makeProject({
      "packages/api/.gitignore": ".env*\n",
      "packages/api/.env": "A=1\n",
    });
    expect(await findingsFor(covered, "VP003")).toEqual([]);

    const open = makeProject({ "packages/api/.env": "A=1\n", "packages/web/.gitignore": ".env*\n" });
    const findings = await findingsFor(open, "VP003");
    expect(findings.map((f) => f.file)).toEqual(["packages/api/.env"]);
  });

  it("lets a deeper .gitignore re-include a file the parent ignored", async () => {
    const root = makeProject({
      ".gitignore": ".env*\n",
      "app/.gitignore": "!.env.local\n",
      "app/.env.local": "A=1\n",
      "app/.env": "A=1\n",
    });
    const findings = await findingsFor(root, "VP003");
    expect(findings.map((f) => f.file)).toEqual(["app/.env.local"]);
  });
});
