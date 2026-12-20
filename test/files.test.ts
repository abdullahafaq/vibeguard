import { describe, expect, it } from "vitest";
import { isBinaryFile, MAX_FILE_BYTES, walk } from "../src/files.js";
import { createIgnoreMatcher } from "../src/ignore.js";
import { findingsFor, makeProject } from "./helpers.js";

describe("walk", () => {
  it("skips dependency, build and cache folders", () => {
    const root = makeProject({
      "src/index.ts": "x",
      "node_modules/pkg/index.js": "x",
      ".git/config": "x",
      "dist/out.js": "x",
      ".next/server.js": "x",
      "build/a.js": "x",
      "coverage/lcov.info": "x",
      ".venv/lib/site.py": "x",
      "__pycache__/a.pyc": "x",
      "target/debug/main": "x",
      "packages/web/node_modules/x/index.js": "x",
    });
    const { files } = walk(root);
    expect(files.map((f) => f.relPath)).toEqual(["src/index.ts"]);
  });

  it("includes dotfiles, uses posix paths and sorts the result", () => {
    const root = makeProject({ "b/z.ts": "x", "a.ts": "x", ".env": "A=1", "b/.env.local": "A=1" });
    expect(walk(root).files.map((f) => f.relPath)).toEqual([".env", "a.ts", "b/.env.local", "b/z.ts"]);
  });

  it("keeps binary and large files out of content checks, but still lists them", () => {
    const root = makeProject({
      "logo.png": Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x01]),
      "big.json": "x".repeat(MAX_FILE_BYTES + 1),
      "small.ts": "x",
    });
    const { files, allFiles } = walk(root);
    expect(files.map((f) => f.relPath)).toEqual(["small.ts"]);
    expect(allFiles.map((f) => f.relPath)).toEqual(["big.json", "logo.png", "small.ts"]);
  });

  it("skips vibepatrol's own JSON reports so a second scan doesn't report them again", () => {
    const root = makeProject({
      "report.json": '{\n  "tool": "vibepatrol",\n  "findings": []\n}\n',
      "data.json": '{\n  "tool": "something-else"\n}\n',
    });
    expect(walk(root).files.map((f) => f.relPath)).toEqual(["data.json"]);
  });

  it("detects binary files by looking for NUL bytes", () => {
    const root = makeProject({ "a.bin": Buffer.from([1, 2, 0, 3]), "b.txt": "hello" });
    expect(isBinaryFile(`${root}/a.bin`)).toBe(true);
    expect(isBinaryFile(`${root}/b.txt`)).toBe(false);
  });
});

describe(".vibepatrolignore", () => {
  it("skips matching files and folders", () => {
    const root = makeProject({
      ".vibepatrolignore": "# test fixtures\nfixtures/\n*.generated.ts\n/docs/examples/**\n",
      "fixtures/keys.ts": "x",
      "src/fixtures/more.ts": "x",
      "src/api.generated.ts": "x",
      "docs/examples/a/b.ts": "x",
      "docs/guide.md": "x",
      "src/app.ts": "x",
    });
    expect(walk(root).files.map((f) => f.relPath)).toEqual([
      ".vibepatrolignore",
      "docs/guide.md",
      "src/app.ts",
    ]);
  });

  it("silences findings from ignored paths", async () => {
    const root = makeProject({
      ".vibepatrolignore": "legacy/\n",
      "legacy/server.js": "app.use(cors§());\n",
      "server.js": "app.use(cors§());\n",
    });
    const findings = await findingsFor(root, "VP008");
    expect(findings.map((f) => f.file)).toEqual(["server.js"]);
  });
});

describe("createIgnoreMatcher", () => {
  const match = createIgnoreMatcher(
    [
      "",
      "# comment",
      "node_modules/",
      "*.log",
      "/root-only.txt",
      "docs/**/*.md",
      "secret?.txt",
      ".env*",
      "!.env.example",
    ].join("\n"),
  );

  it("handles folders, globs, anchors and negation", () => {
    expect(match("node_modules", true)).toBe(true);
    expect(match("node_modules/react/index.js")).toBe(true);
    expect(match("a/b/debug.log")).toBe(true);
    expect(match("root-only.txt")).toBe(true);
    expect(match("sub/root-only.txt")).toBe(false);
    expect(match("docs/a/b/c.md")).toBe(true);
    expect(match("docs/readme.md")).toBe(true);
    expect(match("secret1.txt")).toBe(true);
    expect(match("secret12.txt")).toBe(false);
    expect(match(".env.local")).toBe(true);
    expect(match(".env.example")).toBe(false);
    expect(match("src/index.ts")).toBe(false);
  });

  it("treats a trailing slash as folders only", () => {
    const dirOnly = createIgnoreMatcher("build/\n");
    expect(dirOnly("build", true)).toBe(true);
    expect(dirOnly("build", false)).toBe(false);
    expect(dirOnly("build/app.js")).toBe(true);
  });
});
