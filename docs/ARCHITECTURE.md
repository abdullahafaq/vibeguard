# Architecture

How vibepatrol is put together, and how to add a rule. If you've written a little TypeScript, you can follow this.

## Design goals

- **Never a false all-clear.** If a file could not be read, the report says so in every format.
- **Beginner-first output.** Every finding says what, why and how to fix, in plain English.
- **High signal.** A few checks that are almost always right beat hundreds that cry wolf.
- **Never print a secret.** Anything shown to the user goes through masking first.
- **Offline and dependency-free.** Only Node's standard library at runtime. No network calls, ever.
- **Fail safe.** If git is missing or a file can't be read, skip it and carry on. Never crash a scan over one file.

## Project layout

```text
src/
  cli.ts            Argument parsing, help and version, dispatch to commands, exit codes
  scan.ts           scan(root, options): walks files, runs rules, sorts findings
  files.ts          The file walker: skipped folders, binary and size limits, .vibepatrolignore
  ignore.ts         A small gitignore-style pattern matcher (used for .vibepatrolignore and .gitignore)
  git.ts            isRepo / isTracked / isIgnored via the git CLI, all fail-safe
  mask.ts           maskSecret(): keeps a known prefix and the last 4 characters
  context.ts        isClientSide(): the "does this file reach the browser?" heuristic
  types.ts          Rule, Finding, RuleContext, ScanResult and friends
  rules/
    index.ts        ALL_RULES, in id order
    util.ts         Shared helpers: file filters, line numbers, snippets, regex iteration
    secrets.ts      VP001, VP002, VP003, VP014, VP015, VP016
    supabase.ts     VP005, VP006, VP017, VP018
    firebase.ts     VP007
    ai.ts           VP004
    web.ts          VP008, VP009, VP010, VP012, VP013
    repo.ts         VP011
  report/
    text.ts         The coloured terminal report
    json.ts         Stable JSON
    sarif.ts        SARIF 2.1.0 for GitHub code scanning
    markdown.ts     For PR comments and CI job summaries
    summary.ts      Shared counts, verdicts and skipped-file helpers used by every reporter
test/
  helpers.ts        makeProject(), gitInit(), fakeToken() and findingsFor() for building throwaway projects
  *.test.ts         One test file per rule module, plus the CLI, walker, masking and reports
```

## How a scan works

```text
  vibepatrol ./my-app
        │
        ▼
  cli.ts         parse flags, pick the command
        │
        ▼
  scan.ts        build a RuleContext ──► files.ts   walk the folder
        │                            ──► git.ts     ask git what's tracked or ignored
        │                            ──► context.ts guess which files reach the browser
        ▼
  rules/*        each rule's check(ctx) returns Finding[]
        │
        ▼
  scan.ts        drop ignored rules, sort most severe first
        │
        ▼
  report/*       text, json, sarif or markdown ──► stdout or --output file
        │
        ▼
  cli.ts         exit 0, 1 (findings at or above --fail-on) or 2 (error)
```

Step by step:

1. **Parse.** `cli.ts` uses `node:util`'s `parseArgs`. Unknown flags or a bad `--format` exit with code 2 and a helpful message.
2. **Walk.** `files.ts` lists every file under the root, skipping `node_modules`, `.git`, build output (`dist`, `build`, `out`, `.next`, `.nuxt`, `.svelte-kit`, `.vercel`, `.turbo`), `coverage`, `vendor`, Python virtualenvs and caches, `target`, symlinks, and anything matched by `.vibepatrolignore`. It returns two lists:
   - `allFiles`: everything it saw. Rules that only care about **names** (like VP014's `id_rsa`) use this.
   - `files`: text files under 1 MB. A file is treated as binary if its first 8 KB contain a NUL byte. Rules that read **contents** use this. vibepatrol's own JSON reports are left out too, so scanning a folder that holds an earlier `--format json` report doesn't report everything twice.
3. **Build the context.** `scan.ts` creates a `RuleContext` with the file lists, a cached `readFile`, git helpers, the client-side guesser and a matcher for the root `.gitignore`.
4. **Run rules.** Every rule in `ALL_RULES` (minus any passed to `--ignore`) gets the same context and returns findings. Rules don't know about each other.
5. **Sort.** Duplicates are dropped, then findings are ordered by severity, rule id, file and line, so output is the same on every run.
6. **Report.** The chosen reporter turns the `ScanResult` into text. Snippets are masked before they get here.
7. **Exit.** `cli.ts` compares the worst finding against `--fail-on` and sets the exit code.

### The pieces rules get

```ts
interface RuleContext {
  root: string;                       // absolute path being scanned
  files: SourceFile[];                // text files under 1 MB (relPath is posix, relative to root)
  allFiles: SourceFile[];             // every file, including binary and large ones
  readFile(relPath: string): string;  // cached
  git: GitHelpers;                    // isRepo(), isTracked(), isIgnored(); null when git can't answer
  isClientSide(relPath: string): boolean;
  gitignore: IgnoreMatcher | null;    // the root .gitignore, for when git isn't available
}
```

Helpers in `src/rules/util.ts` you'll probably want:

| Helper | What it does |
|---|---|
| `codeFiles(ctx)` | Source and config files only: no Markdown, lockfiles, minified bundles or `.env` files |
| `envFiles(ctx)` | `.env`, `.env.local`, `.env.production` and so on |
| `new LineIndex(text)` | Turns a character offset into a 1-based line and column |
| `matchAll(regex, text)` | Iterates regex matches safely |
| `findingAt(ruleId, severity, file, index, offset, message)` | Builds a `Finding` with line, column and a masked snippet |
| `exposureOf(ctx, relPath, severity)` | For secret files: is it committed, merely not ignored, or safe? |

## Adding a rule

Say you want to catch login tokens saved in `localStorage`, where any injected script can read them. Here's the whole journey.

### 1. Check it's a good fit

A vibepatrol rule should be:

- **common**: beginners and AI tools actually do this,
- **costly**: it leads to a bill, a data leak or an account takeover,
- **static**: you can spot it by reading files, without running the app,
- **precise**: it's almost always a real problem when it matches.

If it's borderline, open a [new rule issue](https://github.com/abdullahafaq/vibepatrol/issues/new?template=new_rule.yml) first and we'll talk it through.

### 2. Pick an id and a module

Ids are sequential and never reused: the next free one is `VP019`. Put the rule in the module that matches its category (`secrets.ts`, `supabase.ts`, `firebase.ts`, `ai.ts`, `web.ts` or `repo.ts`), or a new module if none fit.

### 3. Write the rule

```ts
// src/rules/web.ts
import type { Finding, Rule } from "../types.js";
import { codeFiles, findingAt, LineIndex, matchAll } from "./util.js";

const TOKEN_IN_STORAGE = /localStorage\.setItem\(\s*["'](?:token|jwt|access_token|auth_token)["']/g;

const vp019: Rule = {
  id: "VP019",
  title: "Login token stored in localStorage",
  severity: "medium",
  category: "web",
  summary: "A login token is saved where any script on the page can read it.",
  why:
    "Anything in localStorage can be read by any JavaScript running on your page. " +
    "If an attacker ever gets a script in (through an XSS bug or a bad package), they can copy the token and log in as your user.",
  fix:
    "Keep the session in an httpOnly cookie set by your server, so page scripts can't read it.\n" +
    "Most auth libraries (NextAuth, Supabase Auth with SSR, Lucia) can do this for you.",
  docs: "https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html#local-storage",
  check(ctx) {
    const findings: Finding[] = [];
    for (const file of codeFiles(ctx)) {
      const text = ctx.readFile(file.relPath);
      if (!text.includes("localStorage")) continue; // cheap pre-check before the regex
      const index = new LineIndex(text);
      for (const match of matchAll(TOKEN_IN_STORAGE, text)) {
        findings.push(
          findingAt("VP019", "medium", file.relPath, index, match.index, "Login token saved in localStorage"),
        );
      }
    }
    return findings;
  },
};

// at the bottom of the file, add it to the module's list
export const webRules: Rule[] = [vp008, vp009, vp010, vp012, vp013, vp019];
```

Writing tips:

- `why` is 2 to 3 sentences. The first sentence is what the terminal shows, so make it count on its own.
- `fix` is steps. The first line is what the terminal shows; the rest appears in `vibepatrol explain`.
- `message` is specific to this finding ("Login token saved in localStorage"), not a repeat of the title.
- Never put a secret in `message`. Snippets made by `findingAt` are masked for you; if you build your own, run it through `maskSecret` or `redact` from `src/mask.ts`.
- Prefer a cheap `includes()` check before running a regex over every file.

### 4. Register it

Adding the rule to its module's exported list (like `webRules` above) is enough. `src/rules/index.ts` collects every module's list into `ALL_RULES` and sorts it by id, and that's all the CLI, `rules`, `explain` and every reporter need. Only a brand new module has to be imported in `index.ts`.

### 5. Test it

Add cases to the rule module's test file (for example `test/web.test.ts`). Cover at least one thing that **should** be flagged and one look-alike that **must not** be.

```ts
import { describe, expect, it } from "vitest";
import { findingsFor, makeProject } from "./helpers.js";

describe("VP019", () => {
  it("flags a token saved in localStorage", async () => {
    // "§" is stripped by makeProject(), so this test file doesn't trip the rule itself
    const root = makeProject({
      "src/auth.ts": 'localStorage§.setItem("token", session.access_token);\n',
    });
    const findings = await findingsFor(root, "VP019");
    expect(findings).toHaveLength(1);
    expect(findings[0]?.line).toBe(1);
  });

  it("ignores unrelated localStorage use", async () => {
    const root = makeProject({
      "src/theme.ts": 'localStorage.setItem("theme", "dark");\n',
    });
    expect(await findingsFor(root, "VP019")).toHaveLength(0);
  });
});
```

Helpers in `test/helpers.ts`:

| Helper | What it does |
|---|---|
| `makeProject(files)` | Writes `{ "path": "contents" }` into a fresh temp folder and returns its path. Removes every `§`, so you can split risky patterns in the test source. |
| `gitInit(root, paths)` | Turns the folder into a git repo and stages `paths`, for rules that ask git what's tracked |
| `fakeToken(length)` | A random-looking run of letters and digits for building secret-shaped strings at runtime |
| `findingsFor(root, ruleId)` | Scans the folder and returns only that rule's findings |

> [!IMPORTANT]
> **Never commit a secret-shaped string**, not even a fake one. GitHub push protection and other scanners can't tell it's fake. Build them at runtime instead:
>
> ```ts
> const fakeKey = "sk-" + "ant-" + "api03-" + fakeToken(80);
> ```

### 6. Document it

- `docs/RULES.md`: a new section with what it catches, why it matters, how to fix (bad and good code) and how to silence it. Add it to the contents table.
- `README.md`: a row in the "What it checks" table.
- `CHANGELOG.md`: a line under `Unreleased`.

### 7. Check everything

```bash
npm run lint
npm run typecheck
npm test
npm run build
node dist/cli.js ./some-real-project
```

Run it on a couple of real projects and read every finding. If you'd roll your eyes at one, so will users: tighten the rule before opening the pull request.
