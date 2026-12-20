<p align="center">
  <img src="assets/vibepatrol-logo.svg" alt="vibepatrol" width="420">
</p>

<p align="center">
  <strong>A safety check for apps you built with AI.</strong><br>
  Finds the mistakes that leak keys, data and money, and explains how to fix them in plain English. Runs offline. Works with your AI coding agent.
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-it-checks">What it checks</a> ·
  <a href="#use-it-with-ai-agents">AI agents</a> ·
  <a href="docs/CI.md">CI</a> ·
  <a href="docs/I-LEAKED-A-KEY.md">I leaked a key</a> ·
  <a href="docs/ROADMAP.md">Roadmap</a> ·
  <a href="docs/FAQ.md">FAQ</a>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/vibepatrol"><img alt="npm version" src="https://img.shields.io/npm/v/vibepatrol?style=for-the-badge&labelColor=17110e&color=ff6a3d&logo=npm&logoColor=white"></a>
  <a href="https://github.com/abdullahafaq/vibepatrol/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/abdullahafaq/vibepatrol/ci.yml?branch=main&style=for-the-badge&labelColor=17110e&label=CI&logo=githubactions&logoColor=white"></a>
  <a href="LICENSE"><img alt="Licence: MIT" src="https://img.shields.io/badge/licence-MIT-ff6a3d?style=for-the-badge&labelColor=17110e"></a>
  <a href="#privacy"><img alt="Runs offline" src="https://img.shields.io/badge/runs-offline-ff6a3d?style=for-the-badge&labelColor=17110e"></a>
  <a href="package.json"><img alt="Zero dependencies" src="https://img.shields.io/badge/dependencies-0-ff6a3d?style=for-the-badge&labelColor=17110e"></a>
</p>

---

> [!TIP]
> New to building with AI? vibepatrol is one step of **[howtovibe](https://howtovibe.iabd.dev/)**, a free course on building with AI the proper way: plan, structure, prompt, secure and ship. Its sibling [groundwork](https://github.com/abdullahafaq/groundwork) plans a project before you build it.

You asked Grok Build (formerly Cursor), Claude Code, Lovable, Bolt or v0 for an app, and now you have one. It works. But is your OpenAI key sitting in the browser bundle? Is your Supabase table readable by anyone with the URL? Did `.env` just go to GitHub?

vibepatrol answers those questions in one command. It runs on your machine, needs no account and sends nothing anywhere.

The tools that catch this class of problem (gitleaks, Semgrep, trufflehog) are excellent, but they are built for security engineers and their output assumes you know what a finding means. vibepatrol checks the handful of mistakes that most often hurt people who build with AI, explains each one the way a friend would (what is wrong, why it matters, how to fix it) and never prints a full secret, even in its own output.

<p align="center">
  <img src="assets/demo.svg" alt="vibepatrol output: two critical findings and one high, each with a plain-English why and fix" width="860">
</p>

## Quick start

You need [Node.js](https://nodejs.org) 20 or newer. From the root of your project:

```bash
npx vibepatrol
```

No install, no config, no sign-up. Scan another folder with `npx vibepatrol ./path/to/app`. For one finding in full:

```bash
npx vibepatrol explain VP005
```

In CI or anywhere you want repeatable results, pin the version so a new release never changes your build:

```bash
npx --yes vibepatrol@0.2.4 . --fail-on high
```

## What it checks

Eighteen checks, chosen because they are common in AI-built apps and expensive when they go wrong. Each rule links to a full explanation with bad and good code.

| Category | ID | Severity | What it looks for |
|---|---|---|---|
| Secrets | [VP001](docs/RULES.md#vp001-secret-key-hardcoded-in-code) | critical | Secret key hardcoded in code (Anthropic, OpenAI, xAI, Groq, Perplexity, Replicate, Stripe, AWS, GitHub, Slack, Supabase, Resend, SendGrid, npm, Hugging Face, private keys) |
| Secrets | [VP002](docs/RULES.md#vp002-secret-exposed-through-a-public-env-variable) | critical | Secret exposed through a public env variable (`NEXT_PUBLIC_`, `VITE_`, `EXPO_PUBLIC_` and friends) |
| Secrets | [VP003](docs/RULES.md#vp003-env-file-can-end-up-on-github) | critical | `.env` file committed, or not covered by `.gitignore` |
| Secrets | [VP014](docs/RULES.md#vp014-private-key-or-credentials-file-in-the-project) | critical | Private key or credentials file in the project (`.pem`, `id_rsa`, service account JSON) |
| Secrets | [VP015](docs/RULES.md#vp015-database-password-hardcoded-in-a-connection-string) | high | Database password hardcoded in a connection string |
| Secrets | [VP016](docs/RULES.md#vp016-hardcoded-password-or-secret-in-a-variable) | high | Hardcoded password or secret in a variable (`password`, `secret`, `api_key` and similar) |
| AI | [VP004](docs/RULES.md#vp004-ai-sdk-called-straight-from-the-browser) | high | AI SDK called straight from the browser (`dangerouslyAllowBrowser: true`) |
| Supabase | [VP005](docs/RULES.md#vp005-supabase-table-without-row-level-security) | high | Table without Row Level Security |
| Supabase | [VP006](docs/RULES.md#vp006-supabase-service-role-key-used-in-browser-code) | critical | Service role key used in browser code |
| Supabase | [VP017](docs/RULES.md#vp017-supabase-policy-that-lets-everyone-in) | high | Policy that lets everyone in (`USING (true)`) |
| Supabase | [VP018](docs/RULES.md#vp018-orm-table-without-row-level-security) | medium | Drizzle or Prisma table with no migration that turns on RLS |
| Firebase | [VP007](docs/RULES.md#vp007-firebase-rules-let-anyone-read-or-write) | critical | Rules that let anyone read or write |
| Web | [VP008](docs/RULES.md#vp008-cors-open-to-every-website) | medium | CORS open to every website |
| Web | [VP009](docs/RULES.md#vp009-sql-built-by-gluing-strings-together) | high | SQL built by gluing strings together (SQL injection) |
| Web | [VP010](docs/RULES.md#vp010-code-that-runs-or-renders-untrusted-input) | medium | Code that runs or renders untrusted input (`eval`, `dangerouslySetInnerHTML`, `innerHTML`, `v-html`) |
| Web | [VP012](docs/RULES.md#vp012-weak-or-hardcoded-auth-secret) | high | Weak or hardcoded auth secret (JWT, sessions, NextAuth) |
| Web | [VP013](docs/RULES.md#vp013-debug-mode-left-on) | medium | Debug mode left on (Django, Flask, Express) |
| Repo | [VP011](docs/RULES.md#vp011-missing-or-thin-gitignore) | low | Missing or thin `.gitignore` |

Some rules adjust severity to what they find. VP008 rises to high when cookies are allowed too, and VP003 and VP014 start at critical when the file is committed and drop to high when it is not yet. Rule ids are stable: they are never renamed or reused, so they are safe to use in scripts and CI.

## Output formats

Choose with `--format`. All four describe the same scan.

| Format | Use it for |
|---|---|
| `text` | Reading in the terminal. Coloured, grouped, with a plain-English why and fix for every finding. The default. |
| `json` | Scripts and AI agents. Each finding has `ruleId`, `severity`, `file`, `line`, a masked `snippet`, `why`, `fix`, `docs` and a stable `fingerprint`. The report also lists `skipped` files and a `complete` flag. |
| `sarif` | GitHub code scanning and other SARIF 2.1.0 tools. Each result carries a partial fingerprint so alerts are tracked across commits. |
| `markdown` | Pull request comments and CI job summaries. |

Secrets are always masked: you see the known prefix and the last four characters, never the whole key.

## Usage

```text
vibepatrol [path]               scan path (default .)
vibepatrol scan [path]          same
vibepatrol explain <RULE_ID>    why it matters and how to fix it
vibepatrol rules                list all rules
vibepatrol init [path]          add a GitHub Actions workflow; never overwrites existing files
```

| Option | What it does |
|---|---|
| `-f, --format <text\|json\|sarif\|markdown>` | Output format. Default `text`. |
| `-o, --output <file>` | Write the report to a file. Refuses to overwrite an existing file unless you add `--force`. |
| `--force` | Let `--output` overwrite an existing file. |
| `--fail-on <critical\|high\|medium\|low\|none>` | Exit 1 if anything is at or above this severity. Default `high`. |
| `--fail-on-skipped` | Exit 1 if any file could not be fully checked. |
| `--ignore <VP001,VP008>` | Skip these rules. |
| `--no-color` | Plain output. Colour is also off when output is not a terminal or `NO_COLOR` is set. |
| `-q, --quiet` | Only print findings and the summary line. |
| `-h, --help`, `-v, --version` | Help and version. |

| Exit code | Meaning |
|---|---|
| `0` | Nothing at or above `--fail-on`. |
| `1` | Findings at or above `--fail-on`, or `--fail-on-skipped` was set and a file was skipped. |
| `2` | Usage or runtime error. |

To skip files or folders on every run, list them in a `.vibepatrolignore` file at the project root (gitignore-style patterns). See [Silencing a finding](docs/RULES.md#silencing-a-finding).

### Skipped files: never a false all-clear

vibepatrol will not tell you a project is clean if it could not read part of it. Files that are too large, unreadable or in an unsupported text encoding are listed in every format (the `skipped` array in JSON, a notice in SARIF) and the text report ends with a warning instead of a green tick. Add `--fail-on-skipped` to turn that into a failing exit code. The GitHub Action does this by default.

## Use it in CI

The quickest route is `npx vibepatrol init`, which writes `.github/workflows/vibepatrol.yml`. Or add the GitHub Action yourself, pinned to a release:

```yaml
name: vibepatrol
on: [push, pull_request]

permissions:
  contents: read
  security-events: write # upload results to code scanning
  actions: read          # needed by the SARIF upload on private repos

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: abdullahafaq/vibepatrol@v0.2.4
        with:
          fail-on: high          # critical | high | medium | low | none
          fail-on-skipped: true  # a partial scan is not an all-clear
```

The action fails the job on anything high or worse, and uploads a SARIF report so findings appear in your repo's **Security** tab and inline on pull requests. The upload works on public repos and on private repos with GitHub Code Security; elsewhere it is skipped with a warning and the check still runs. Turn it off with `sarif: false`. [docs/CI.md](docs/CI.md) covers every input, private repos, job summaries, pre-commit hooks and other CI systems.

## Use it with AI agents

vibepatrol ships an [Agent Skill](https://agentskills.io) so your coding agent can run it for you: scan before shipping, fix the critical and high findings one at a time with the smallest change, never print or commit a secret, send you to rotate a leaked key first, and re-scan until clean. It reports any skipped files honestly.

| Agent | Install |
|---|---|
| **Claude Code** | `/plugin marketplace add abdullahafaq/vibepatrol` then `/plugin install vibepatrol@vibepatrol` |
| **Codex** | `codex plugin marketplace add abdullahafaq/vibepatrol`, then install from `/plugins` |
| **GitHub Copilot CLI** | `copilot plugin marketplace add abdullahafaq/vibepatrol` then `copilot plugin install vibepatrol@vibepatrol` |
| **Gemini CLI** | `gemini extensions install https://github.com/abdullahafaq/vibepatrol` |
| **Grok Build** | Customize, then Plugins, and add `https://github.com/abdullahafaq/vibepatrol` |
| **Antigravity** | `agy plugin install https://github.com/abdullahafaq/vibepatrol` |
| **OpenCode and others** | `npx skills add abdullahafaq/vibepatrol` (Node 22.20 or newer) |
| **Manual** | Copy `skills/vibepatrol` into `.agents/skills/` (project) or `~/.agents/skills/` (global) |

Only the Claude Code manifest has been validated (`claude plugin validate`); the other routes follow each agent's documented format and have not been run end to end. See [docs/AGENTS.md](docs/AGENTS.md) for details and troubleshooting. The skill calls `npx --yes vibepatrol@0.2.4`, so it needs Node 20 or newer on the machine.

## I leaked a key, what now?

**Rotate it first.** Deleting the file or rewriting git history does not make it safe, because it may already have been copied. [docs/I-LEAKED-A-KEY.md](docs/I-LEAKED-A-KEY.md) walks through the next ten minutes, with direct links to rotate keys at Anthropic, OpenAI, Stripe, AWS, GitHub, Supabase and Firebase, and how to clean up git history afterwards.

## Where it fits

vibepatrol is the friendly first check, not a replacement for specialist tools. They work well together:

| Need | Use |
|---|---|
| A quick, readable check of the common mistakes while you build | **vibepatrol** |
| Secrets in git history, many providers, large codebases | [gitleaks](https://github.com/gitleaks/gitleaks), [trufflehog](https://github.com/trufflesecurity/trufflehog) |
| Known vulnerabilities in your dependencies | `npm audit`, [osv-scanner](https://github.com/google/osv-scanner), Dependabot |
| Deep, customisable code analysis | [Semgrep](https://semgrep.dev) |
| A security review of anything handling payments or sensitive data | A person who does this for a living |

## What it does not cover yet

> [!WARNING]
> **A clean scan is not a security audit.** vibepatrol catches a specific list of common, costly mistakes. It does not prove your app is secure.

- It reads your code. It does not run your app, so it cannot see logic bugs such as a missing "is this user allowed to do that?" check.
- It does not check dependencies for known vulnerabilities.
- It does not see your live configuration. If RLS is off in the Supabase dashboard, or a secret is set in your host's dashboard, it cannot know.
- It looks at files as they are now, not git history. A key you deleted last week may still be in an old commit.
- "Client-side" is a best guess from file paths and `"use client"`. It is right for common Next.js, Vite and React layouts and can be wrong for unusual ones.
- It uses pattern matching, so it has false positives and false negatives. If it flags something that is fine, [report it](https://github.com/abdullahafaq/vibepatrol/issues/new?template=false_positive.yml).

Several of these are on the [roadmap](docs/ROADMAP.md).

## Privacy

vibepatrol runs **fully offline**. It reads files on your machine, prints a report and exits. It makes no network requests, collects no telemetry and has no account. Your code and your keys never leave your computer. It has zero runtime dependencies, and the only outside program it calls is `git` (to check which files are tracked or ignored), only if git is installed.

## Docs

| Doc | What is in it |
|---|---|
| [Rules](docs/RULES.md) | Every rule: what it catches, why it matters, how to fix it, how to silence it |
| [CI and git hooks](docs/CI.md) | GitHub Action, SARIF, job summaries, pre-commit hooks, other CI |
| [Using it with AI agents](docs/AGENTS.md) | The skill, install per agent, what it does and does not do |
| [I leaked a key, what now?](docs/I-LEAKED-A-KEY.md) | The next ten minutes, rotation links, cleaning git history |
| [FAQ](docs/FAQ.md) | False positives, `.vibepatrolignore`, privacy, what it does not do |
| [Architecture](docs/ARCHITECTURE.md) | How a scan works, and how to add a rule |
| [Roadmap](docs/ROADMAP.md) | Where it is going, and what is done |
| [Changelog](CHANGELOG.md) | What changed in each release |

## Contributing

Bug reports, false positive reports and new rule ideas are welcome. False positives are especially useful: they are how the rules get sharper. Start with [CONTRIBUTING.md](CONTRIBUTING.md), and if you want to add a rule, [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) has a step-by-step guide. Found a security problem in vibepatrol itself? Please report it privately, see [SECURITY.md](SECURITY.md).

## Licence

[MIT](LICENSE) © 2026 Abdullah Afaq
