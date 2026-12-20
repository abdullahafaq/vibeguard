import { describe, expect, it } from "vitest";
import { createGitHelpers, isGitRepo } from "../src/git.js";
import { gitInit, hasGit, makeProject } from "./helpers.js";

describe("git helpers", () => {
  it("return null (not a guess) outside a git repo", () => {
    const root = makeProject({ "a.txt": "x" });
    const git = createGitHelpers(root);
    expect(git.isRepo()).toBe(false);
    expect(git.isTracked("a.txt")).toBeNull();
    expect(git.isIgnored("a.txt")).toBeNull();
    expect(isGitRepo(root)).toBe(false);
  });

  it.skipIf(!hasGit)("know which files are tracked and which are ignored", () => {
    const root = makeProject({
      "tracked.txt": "x",
      "new.txt": "x",
      "debug.log": "x",
      ".gitignore": "*.log\n",
    });
    gitInit(root, ["tracked.txt", ".gitignore"]);
    const git = createGitHelpers(root);
    expect(git.isRepo()).toBe(true);
    expect(git.isTracked("tracked.txt")).toBe(true);
    expect(git.isTracked("new.txt")).toBe(false);
    expect(git.isIgnored("debug.log")).toBe(true);
    expect(git.isIgnored("new.txt")).toBe(false);
  });

  it.skipIf(!hasGit)("work when the scan root is a subfolder of the repo", () => {
    const root = makeProject({ "apps/web/.env": "A=1", "apps/web/index.ts": "x" });
    gitInit(root, ["apps/web/.env"]);
    const git = createGitHelpers(`${root}/apps/web`);
    expect(git.isTracked(".env")).toBe(true);
    expect(git.isTracked("index.ts")).toBe(false);
  });
});
