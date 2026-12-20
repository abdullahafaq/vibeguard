<p align="center">
  <img src="assets/logo.svg" alt="vibepatrol" width="420">
</p>

<h1 align="center">vibepatrol</h1>

<p align="center">
  <strong>A safety check for apps you built with AI.</strong><br>
  Finds the mistakes that leak keys, data and money, and tells you how to fix them in plain English.
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#what-it-checks">What it checks</a> ·
  <a href="docs/CI.md">CI</a> ·
  <a href="docs/I-LEAKED-A-KEY.md">I leaked a key</a> ·
  <a href="docs/FAQ.md">FAQ</a> ·
  <a href="CONTRIBUTING.md">Contributing</a>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/vibepatrol"><img alt="npm version" src="https://img.shields.io/npm/v/vibepatrol?style=for-the-badge&labelColor=0B1220&color=10B981&logo=npm&logoColor=white"></a>
  <a href="https://github.com/abdullahafaq/vibepatrol/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/abdullahafaq/vibepatrol/ci.yml?branch=main&style=for-the-badge&labelColor=0B1220&label=CI&logo=githubactions&logoColor=white"></a>
  <a href="LICENSE"><img alt="Licence: MIT" src="https://img.shields.io/badge/licence-MIT-10B981?style=for-the-badge&labelColor=0B1220"></a>
  <a href="#privacy"><img alt="Runs offline" src="https://img.shields.io/badge/runs-offline-10B981?style=for-the-badge&labelColor=0B1220"></a>
  <a href="package.json"><img alt="Zero dependencies" src="https://img.shields.io/badge/dependencies-0-10B981?style=for-the-badge&labelColor=0B1220"></a>
</p>

---

> [!TIP]
> New to building with AI? vibepatrol is one step of **[howtovibe](https://abdullahafaq.github.io/howtovibe/)**, a free course on vibe coding the proper way: plan, structure, prompt, secure and ship like an engineer.

You asked Cursor, Claude Code, Lovable, Bolt or v0 for an app, and now you have one. It works. But does it have your OpenAI key sitting in the browser bundle? Is your Supabase table readable by anyone with the URL? Did `.env` just go to GitHub?

vibepatrol answers those questions in one command. It runs on your machine, needs no account and sends nothing anywhere.

## Why I built this

I kept seeing the same story. Someone builds their first real app with an AI tool, ships it, and a week later gets a surprise bill because their API key was in the frontend. Or their users' data was readable by anyone because Row Level Security was never switched on. The AI wrote code that worked, so nobody looked twice.

The tools that catch this stuff (gitleaks, Semgrep, trufflehog) are excellent, but they're built for security engineers. Their output is a wall of rule ids and regexes that scares beginners off. I wanted something that:

- checks the **handful of mistakes** that actually burn new builders,
- explains each one like a friend would: **what** is wrong, **why** it matters and **how** to fix it,
- **never prints your full secret**, even in its own output,
- works with **one command** and no setup.

So I built it.

<p align="center">
  <img src="assets/demo.svg" alt="vibepatrol output: two critical findings and one high, each with a plain-English why and fix" width="860">
</p>

## Quick start

You need [Node.js](https://nodejs.org) 20 or newer. From the root of your project:

```bash
npx vibepatrol
```

That's it. No install, no config, no sign-up. Scan a different folder with `npx vibepatrol ./path/to/app`.

Want the full story on one finding?

```bash
npx vibepatrol explain VP005
```

> [!TIP]
> Run it before every deploy, or let CI do it for you: `npx vibepatrol init` adds a GitHub Actions workflow. See [CI](#use-it-in-ci).

## What it checks

Fourteen checks, chosen because they're common in AI-built apps and expensive when they go wrong. Click any rule for a full explanation with bad and good code.

| ID | Severity | What it looks for |
|---|---|---|
| [VP001](docs/RULES.md#vp001-secret-key-hardcoded-in-code) | critical | Secret key hardcoded in code (Anthropic, OpenAI, Stripe, AWS, GitHub, Slack, private keys, Supabase service role) |
| [VP002](docs/RULES.md#vp002-secret-exposed-through-a-public-env-variable) | critical | Secret exposed through a public env variable (`NEXT_PUBLIC_`, `VITE_`, `EXPO_PUBLIC_` and friends) |
| [VP003](docs/RULES.md#vp003-env-file-can-end-up-on-github) | critical | `.env` file committed, or not covered by `.gitignore` |
| [VP004](docs/RULES.md#vp004-ai-sdk-called-straight-from-the-browser) | high | AI SDK called straight from the browser (`dangerouslyAllowBrowser: true`) |
| [VP005](docs/RULES.md#vp005-supabase-table-without-row-level-security) | high | Supabase table without Row Level Security |
| [VP006](docs/RULES.md#vp006-supabase-service-role-key-used-in-browser-code) | critical | Supabase service role key used in browser code |
| [VP007](docs/RULES.md#vp007-firebase-rules-let-anyone-read-or-write) | critical | Firebase rules let anyone read or write |
| [VP008](docs/RULES.md#vp008-cors-open-to-every-website) | medium | CORS open to every website |
| [VP009](docs/RULES.md#vp009-sql-built-by-gluing-strings-together) | high | SQL built by gluing strings together (SQL injection) |
| [VP010](docs/RULES.md#vp010-code-that-runs-or-renders-untrusted-input) | medium | Code that runs or renders untrusted input (`eval`, `dangerouslySetInnerHTML`, `innerHTML`, `v-html`) |
| [VP011](docs/RULES.md#vp011-missing-or-thin-gitignore) | low | Missing or thin `.gitignore` |
| [VP012](docs/RULES.md#vp012-weak-or-hardcoded-auth-secret) | high | Weak or hardcoded auth secret (JWT, sessions, NextAuth) |
| [VP013](docs/RULES.md#vp013-debug-mode-left-on) | medium | Debug mode left on (Django, Flask, Express) |
| [VP014](docs/RULES.md#vp014-private-key-or-credentials-file-in-the-project) | critical | Private key or credentials file in the project (`.pem`, `id_rsa`, service account JSON) |

Some rules adjust severity based on what they find. For example, VP008 goes up to high when cookies are allowed too, and VP003 and VP014 drop to high when the file isn't committed yet.

## Example output

```text
  vibepatrol 0.1.0  scanning ./my-app

  ✖ CRITICAL  VP001  Secret key hardcoded in code
    src/lib/ai.ts:4   Anthropic API key in a file the browser loads
    > const ANTHROPIC_API_KEY = "sk-ant-••••••••3f2a";
    Why  Anyone who can see this file can copy the key and use it as you.
    Fix  Move the call to a server route and read the key from process.env. Then rotate the key.
         Run `vibepatrol explain VP001` for the full walkthrough.

  ✖ CRITICAL  VP002  Secret exposed through a public env variable
    src/lib/summarise.ts:4   VITE_OPENAI_API_KEY is used here and is shipped to the browser
    > headers: { Authorization: `Bearer ${import.meta.env.VITE_OPENAI_API_KEY}` },
    Why  Prefixes like NEXT_PUBLIC_, VITE_, EXPO_PUBLIC_ and REACT_APP_ mean "copy this value into
         the JavaScript bundle".
    Fix  Drop the public prefix, use the variable only in server code, and rotate the key.
         Run `vibepatrol explain VP002` for the full walkthrough.

  ▲ HIGH      VP005  Supabase table without Row Level Security
    supabase/migrations/0001_init.sql:12   Table "public.notes" is created with Row Level Security off
    > create table public.notes (
    Why  Supabase lets the browser talk to your database directly using the anon key, which is
         public by design.
    Fix  Turn on RLS for the table, then add policies that say who can do what.
         Run `vibepatrol explain VP005` for the full walkthrough.

  ──────────────────────────────────────────
  2 critical · 1 high · 0 medium · 0 low   in 141 files (0.02s)
  Not safe to ship yet. Fix the critical ones first.
```

Secrets are always masked: you see the known prefix and the last four characters, never the whole key.

When everything is clean you get `✔ No issues found in 141 files. Nice.`, plus a reminder that a clean scan isn't a full security review (more on that [below](#honest-limits)).

## Usage

```text
vibepatrol [path]               scan path (default .)
vibepatrol scan [path]          same
vibepatrol explain <RULE_ID>    print a rule's title, severity, why, fix, docs link
vibepatrol rules                list all rules (id, severity, title)
vibepatrol init [path]          add a GitHub Actions workflow (.github/workflows/vibepatrol.yml)
                               and print how to add a pre-commit hook; never overwrites existing files
```

| Option | What it does |
|---|---|
| `-f, --format <text\|json\|sarif\|markdown>` | Output format. Default `text`. |
| `-o, --output <file>` | Write the report to a file instead of the terminal. |
| `--fail-on <critical\|high\|medium\|low\|none>` | Exit with code 1 if anything is at or above this severity. Default `high`. |
| `--ignore <VP001,VP008>` | Skip these rules. |
| `--no-color` | Plain output. Colour is also off when output isn't a terminal or `NO_COLOR` is set. |
| `-q, --quiet` | Only print findings and the summary line. |
| `-h, --help` | Show help. |
| `-v, --version` | Show the version. |

| Exit code | Meaning |
|---|---|
| `0` | Nothing at or above `--fail-on`. |
| `1` | Findings at or above `--fail-on`. |
| `2` | Usage or runtime error. |

To skip files or folders on every run, list them in a `.vibepatrolignore` file at the project root (gitignore-style patterns). See [Silencing a finding](docs/RULES.md#silencing-a-finding).

## Use it in CI

The quickest route is `npx vibepatrol init`, which writes `.github/workflows/vibepatrol.yml` for you. Or add the GitHub Action yourself:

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
      - uses: actions/checkout@v4
      - uses: abdullahafaq/vibepatrol@v0
        with:
          fail-on: high # critical | high | medium | low | none
```

The action fails the job on anything high or worse, and uploads a SARIF report so findings show up in your repo's **Security** tab and inline on pull requests. That upload works on public repos, and on private repos that have GitHub Code Security turned on. Elsewhere it's skipped with a warning and the check still runs. Turn the upload off with `sarif: false`.

[docs/CI.md](docs/CI.md) covers all the inputs, private repos, Markdown job summaries, pre-commit hooks (plain git or husky) and other CI systems.

## I leaked a key, what now?

**Rotate it first.** Deleting the file or rewriting git history doesn't make it safe, because it may already have been copied. [docs/I-LEAKED-A-KEY.md](docs/I-LEAKED-A-KEY.md) walks you through the next ten minutes, with direct links to rotate keys at Anthropic, OpenAI, Stripe, AWS, GitHub, Supabase and Firebase, and how to clean up your git history afterwards.

## Privacy

vibepatrol runs **fully offline**. It reads files on your machine, prints a report and exits. It makes no network requests, collects no telemetry and has no account. Your code and your keys never leave your computer.

It has zero runtime dependencies, so there's nothing extra pulled in when you run it. The only outside program it calls is `git` (to check which files are tracked or ignored), and only if git is installed.

## Honest limits

> [!WARNING]
> **A clean scan is not a security audit.** vibepatrol catches a specific list of common, costly mistakes. It does not prove your app is secure.

Things to know:

- It reads your code. It doesn't run your app, so it can't see bugs in your logic, like a missing "is this user allowed to do that?" check.
- It doesn't check your dependencies for known vulnerabilities. Use `npm audit` or Dependabot for that.
- It doesn't see your live config. If you turned RLS off in the Supabase dashboard, or set a secret in your host's dashboard, it can't know.
- It looks at your files as they are now, not at your git history. A key you deleted last week may still be in an old commit.
- "Client-side" is a best guess from file paths and `"use client"`. It's right for common Next.js, Vite and React layouts, and can be wrong for unusual ones.
- Pattern matching has false positives and false negatives. If it flags something that's fine, [tell me](https://github.com/abdullahafaq/vibepatrol/issues/new?template=false_positive.yml).

If you're handling payments, health data or anything sensitive, get a real review from someone who does this for a living.

## Docs

| Doc | What's in it |
|---|---|
| [Rules](docs/RULES.md) | Every rule: what it catches, why it matters, how to fix it, how to silence it |
| [CI and git hooks](docs/CI.md) | GitHub Action, SARIF, job summaries, pre-commit hooks, other CI |
| [I leaked a key, what now?](docs/I-LEAKED-A-KEY.md) | The next ten minutes, rotation links, cleaning git history |
| [FAQ](docs/FAQ.md) | False positives, `.vibepatrolignore`, privacy, what it doesn't do |
| [Architecture](docs/ARCHITECTURE.md) | How a scan works, and how to add a rule |
| [Changelog](CHANGELOG.md) | What changed in each release |

## Contributing

Bug reports, false positive reports and new rule ideas are all welcome. False positives are especially useful: they're how the rules get sharper. Start with [CONTRIBUTING.md](CONTRIBUTING.md), and if you want to add a rule, [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) has a step-by-step guide.

Found a security problem in vibepatrol itself? Please report it privately, see [SECURITY.md](SECURITY.md).

## Licence

[MIT](LICENSE) © 2026 Abdullah Afaq
