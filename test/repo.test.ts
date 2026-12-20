import { describe, expect, it } from "vitest";
import { findingsFor, gitInit, hasGit, makeProject } from "./helpers.js";

describe("VG011 missing or thin .gitignore", () => {
  it("flags a Node project with no .gitignore", async () => {
    const root = makeProject({ "package.json": "{}\n", "index.js": "console.log(1);\n" });
    const findings = await findingsFor(root, "VG011");
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "low", file: ".gitignore" });
    expect(findings[0]?.message).toContain("No .gitignore");
  });

  it("flags a .gitignore that misses node_modules and .env files", async () => {
    const root = makeProject({ "package.json": "{}\n", ".gitignore": "dist/\n*.log\n" });
    const messages = (await findingsFor(root, "VG011")).map((f) => f.message);
    expect(messages).toEqual([
      ".gitignore does not cover node_modules",
      ".gitignore does not cover .env files",
    ]);
  });

  it("is happy with a sensible .gitignore", async () => {
    const root = makeProject({
      "package.json": "{}\n",
      ".gitignore": "node_modules/\n.env*\n!.env.example\n",
    });
    expect(await findingsFor(root, "VG011")).toEqual([]);
  });

  it("stays quiet for a plain folder that is not a project", async () => {
    const root = makeProject({ "notes.txt": "hello\n" });
    expect(await findingsFor(root, "VG011")).toEqual([]);
  });

  it.skipIf(!hasGit)("checks any git repo, even without package.json", async () => {
    const root = makeProject({ "main.py": "print('hi')\n" });
    gitInit(root);
    const findings = await findingsFor(root, "VG011");
    expect(findings).toHaveLength(1);
  });
});
