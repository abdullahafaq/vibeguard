# Contributing to vibepatrol

Thanks for wanting to help. vibepatrol exists to make beginners' apps safer, so contributions from beginners are just as welcome as anyone else's. If something here is confusing, that's a bug in this file: open an issue and say so.

## Ways to help

| You want to... | Do this |
|---|---|
| Report something broken | Open a [bug report](https://github.com/abdullahafaq/vibepatrol/issues/new?template=bug_report.yml) |
| Report a finding that's actually fine | Open a [false positive report](https://github.com/abdullahafaq/vibepatrol/issues/new?template=false_positive.yml) (these are gold) |
| Suggest a new check | Open a [new rule idea](https://github.com/abdullahafaq/vibepatrol/issues/new?template=new_rule.yml) |
| Fix a typo or improve the docs | Just open a pull request |
| Write code | Read on |
| Report a security problem in vibepatrol | **Don't open an issue.** See [SECURITY.md](SECURITY.md) |

## Set up

You need Node.js 20 or newer and git.

```bash
git clone https://github.com/abdullahafaq/vibepatrol.git
cd vibepatrol
npm install
npm run build
node dist/cli.js .
```

The last command runs your local build on the vibepatrol repo itself.

## Scripts

| Command | What it does |
|---|---|
| `npm run build` | Compile TypeScript from `src/` to `dist/` |
| `npm run dev` | Rebuild on every change |
| `npm test` | Run the test suite with Vitest |
| `npm run lint` | Check formatting and lint rules with Biome |
| `npm run format` | Fix formatting with Biome |
| `npm run typecheck` | Type-check everything without building |

Before you open a pull request, make sure these pass. CI runs the same steps on Node 20 and 22, then scans the repo with vibepatrol itself:

```bash
npm run lint && npm run typecheck && npm test && npm run build
```

## How the code is organised

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) walks through the layout, how a scan works and a step-by-step guide to adding a rule with a code template. Start there if you're adding or changing a check.

## House rules

**No runtime dependencies.** vibepatrol runs with `npx` on people's machines and in CI. Every dependency is more to download, more to trust and more to break. Use Node's standard library. Dev dependencies (TypeScript, Vitest, Biome) are fine.

**No network calls.** Not for updates, not for telemetry, not for anything. "Runs fully offline" is a promise in the README.

**Never print a full secret.** Anything shown to the user (messages, snippets, every report format) must be masked. The helpers in `src/mask.ts` and `findingAt` in `src/rules/util.ts` handle this for you.

**Never commit a secret-shaped string, even a fake one.** GitHub push protection and other scanners can't tell a fake key from a real one, so a fake in a test file can block your push or set off alarms in other people's tools. Build them at runtime in tests:

```ts
import { fakeToken } from "./helpers.js";

const fakeKey = "sk-" + "ant-" + "api03-" + fakeToken(80);
```

The same goes for risky code patterns in test fixtures. `makeProject()` strips every `§`, so write `"dangerously§AllowBrowser: true"` and the test file itself stays clean when vibepatrol scans this repo.

In docs, show only obviously masked examples like `sk-ant-••••••••3f2a`.

**Run git safely.** Only through `execFileSync` with an argument array, never a shell string, and always fail safe (return `null` if git isn't there).

**Write for beginners.** Rule text (`why`, `fix`, messages) should make sense to someone in their first month of coding. Plain words, short sentences, say what to actually do. Avoid jargon, or explain it the first time.

**Rule ids are forever.** Never rename or reuse a `VGxxx` id. If a rule is retired, its id stays retired.

## Style

- TypeScript in strict mode, ES modules, `node:` imports.
- Biome handles formatting. Run `npm run format` and don't argue with it.
- Small, named functions with a short comment saying *why*, not *what*.
- Docs and user-facing text use British spelling (colour, behaviour, organise).

## Tests

- One test file per rule module, plus tests for the CLI, the walker, masking and each report format.
- Use `makeProject()` from `test/helpers.ts` to build a throwaway project in a temp folder, and `findingsFor()` to scan it. Don't commit fixture projects.
- Every rule needs at least one **should flag** case and one **must not flag** look-alike. The second is the one that keeps users from turning the tool off.

## Pull requests

1. Fork the repo and create a branch from `main`.
2. Make your change, with tests.
3. Update the docs if anything user-facing changed: `README.md`, `docs/RULES.md` and a line under `Unreleased` in `CHANGELOG.md`.
4. Open the pull request and fill in the template.

Keep pull requests focused: one fix or one rule each. Small pull requests get reviewed fast; big ones wait.

## Code of conduct

Be kind, especially to people who are new. This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md).

## Licence

By contributing, you agree that your contributions are licensed under the [MIT licence](LICENSE).
