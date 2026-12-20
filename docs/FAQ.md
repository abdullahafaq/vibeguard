# FAQ

- [Does vibepatrol send my code anywhere?](#does-vibepatrol-send-my-code-anywhere)
- [It flagged something that's fine. What do I do?](#it-flagged-something-thats-fine-what-do-i-do)
- [How do I skip files or folders?](#how-do-i-skip-files-or-folders)
- [How do I skip a whole rule?](#how-do-i-skip-a-whole-rule)
- [My scan is clean. Is my app secure?](#my-scan-is-clean-is-my-app-secure)
- [Why didn't it catch a key I know is there?](#why-didnt-it-catch-a-key-i-know-is-there)
- [What does the incomplete scan warning mean?](#what-does-the-incomplete-scan-warning-mean)
- [Can an AI agent run it for me?](#can-an-ai-agent-run-it-for-me)
- [Does it scan my git history?](#does-it-scan-my-git-history)
- [Do I need git installed?](#do-i-need-git-installed)
- [Which languages and frameworks does it understand?](#which-languages-and-frameworks-does-it-understand)
- [Why is my Supabase anon key or Firebase API key not flagged?](#why-is-my-supabase-anon-key-or-firebase-api-key-not-flagged)
- [How is this different from gitleaks, trufflehog or Semgrep?](#how-is-this-different-from-gitleaks-trufflehog-or-semgrep)
- [Can I use it in CI?](#can-i-use-it-in-ci)
- [Can I get the results as JSON?](#can-i-get-the-results-as-json)

## Does vibepatrol send my code anywhere?

No. It runs fully offline. It reads files on your machine, prints a report and exits. There are no network requests, no telemetry, no analytics and no account. The only other program it runs is `git` (to ask which files are tracked or ignored), and only if you have git installed.

It also never prints a full secret. Keys in its output are masked down to a known prefix and the last four characters, like `sk-ant-••••••••3f2a`, so it's safe to paste a report into an issue or a chat.

`npx vibepatrol` does download the package from npm the first time you run it, like any `npx` command. The scan itself doesn't touch the network.

## It flagged something that's fine. What do I do?

First, double-check. "It's only in a test file" and "nobody will find that URL" are the two most common reasons people get burned. Read the "Why" line or run `npx vibepatrol explain <RULE_ID>`.

If it really is fine:

1. Skip the file or folder with `.vibepatrolignore`, or skip the rule with `--ignore` (both below).
2. Please [report the false positive](https://github.com/abdullahafaq/vibepatrol/issues/new?template=false_positive.yml). They're the most useful reports I get: they're how the rules get sharper.

## How do I skip files or folders?

Create a file called `.vibepatrolignore` in the root of the project you're scanning. It uses gitignore-style patterns:

```gitignore
# test data with fake keys
test/fixtures/
**/*.test.ts

# a generated file
src/generated/schema.ts
```

Supported: blank lines, `#` comments, `*`, `?`, `**`, a trailing `/` for folders, a leading `/` or a `/` in the middle to anchor to the root, and `!` to re-include a file. Full details are in [Silencing a finding](RULES.md#silencing-a-finding).

## How do I skip a whole rule?

```bash
npx vibepatrol --ignore VP008
npx vibepatrol --ignore VP008,VP013
```

There's no inline "ignore this line" comment. That's deliberate: skips live in one visible place (`.vibepatrolignore` or your CI command), so they're easy to review.

## My scan is clean. Is my app secure?

**Not necessarily.** A clean scan means none of the specific mistakes vibepatrol looks for were found in the files it could read. That's a good sign, not a guarantee.

vibepatrol can't see:

- logic bugs, like an API route that forgets to check who's asking,
- vulnerable dependencies (use `npm audit` or Dependabot),
- your live settings in the Supabase, Firebase or Vercel dashboards,
- secrets in your git history,
- anything that only shows up when the app is running.

If you're handling payments, health data or other people's private information, get a proper review from someone who does security for a living.

## Why didn't it catch a key I know is there?

A few common reasons:

- **It's in a `.env` file.** That's where keys are supposed to live, so VP001 doesn't flag it there. VP003 checks the `.env` file is gitignored instead, and VP002 checks it isn't using a public prefix like `NEXT_PUBLIC_`.
- **It looks like a placeholder.** Values with words like `xxxx`, `your_`, `example`, `replace`, `placeholder` or `dummy` in them, long runs of the same character, or keys that trail off into `...` or `<` are skipped on purpose. So are keys with no digits in them, because every real key has some.
- **The provider isn't on the list.** VP001 recognises Anthropic, OpenAI, xAI, Groq, Perplexity, Replicate, Stripe, AWS, GitHub, Slack, Supabase, Resend, SendGrid, npm and Hugging Face keys, PEM private keys and Supabase service role keys. VP015 and VP016 catch database URLs with a password and secrets assigned to variables such as `password` or `api_key`. More can be added; [suggest one](https://github.com/abdullahafaq/vibepatrol/issues/new?template=new_rule.yml).
- **The file was skipped.** Binary files, text files over 20 MB, minified bundles, lockfiles, symlinks, `node_modules`, build output folders and anything in `.vibepatrolignore` aren't read. When a file that should have been checked can't be read (too large, unreadable or an unsupported text encoding), vibepatrol says so in the report and won't call the scan clean. See [the next question](#what-does-the-incomplete-scan-warning-mean).

## What does the incomplete scan warning mean?

vibepatrol could not fully check some files, for example because they are too large, unreadable or in an unsupported text encoding. The report lists them (and the JSON report has a `skipped` array and `complete: false`). Nothing was found in the files it did read, but it cannot vouch for the others. Look at the listed files yourself, or split or exclude them on purpose. Add `--fail-on-skipped` to make this a failing exit code in CI; the GitHub Action does this by default.

## Can an AI agent run it for me?

Yes. vibepatrol ships an Agent Skill and plugins for Claude Code, Codex, Copilot CLI, Gemini CLI, Grok Build, Antigravity and more. The agent scans, fixes critical and high findings one at a time and re-scans. See [Using vibepatrol with AI agents](AGENTS.md).

## Does it scan my git history?

No, only the files as they are right now. History scanning (`--history`) is on the [roadmap](ROADMAP.md). It does use git to check whether a file like `.env` is **currently tracked**, which is how VP003 knows something was committed.

If you think a key was committed in the past, treat it as leaked: rotate it. [I leaked a key, what now?](I-LEAKED-A-KEY.md) explains how, and how to clean history afterwards. For a full history scan, [gitleaks](https://github.com/gitleaks/gitleaks) and [trufflehog](https://github.com/trufflesecurity/trufflehog) are built for exactly that.

## Do I need git installed?

No. Without git (or outside a git repo), vibepatrol reads your root `.gitignore` itself to decide whether `.env` files and key files are covered. With git it's more accurate, because it asks git directly and can tell you if something is already committed.

## Which languages and frameworks does it understand?

Most checks are aimed at the stacks AI app builders reach for:

- **JavaScript and TypeScript**: Next.js, React (Vite and Create React App), Vue, Nuxt, Svelte, SvelteKit, Astro, Express, Expo
- **Python**: Django and Flask (SQL injection and debug mode)
- **Supabase** SQL migrations and **Firebase** security rules
- `.env` files and `.gitignore`

Secret detection (VP001) reads source and config files in many more languages, including Go, Ruby, PHP, Java, Kotlin, Swift, C#, Dart, Rust, shell scripts, YAML, TOML and Terraform, plus Markdown and text files, because keys get pasted into READMEs too.

## Why is my Supabase anon key or Firebase API key not flagged?

Because they're meant to be public. The Supabase anon (publishable) key and the Firebase web config are designed to ship to the browser. What protects your data is Row Level Security (checked by [VP005](RULES.md#vp005-supabase-table-without-row-level-security)) and Firebase Security Rules (checked by [VP007](RULES.md#vp007-firebase-rules-let-anyone-read-or-write)). The keys that must stay secret, like the Supabase service role key, are flagged by [VP001](RULES.md#vp001-secret-key-hardcoded-in-code), [VP002](RULES.md#vp002-secret-exposed-through-a-public-env-variable) and [VP006](RULES.md#vp006-supabase-service-role-key-used-in-browser-code).

## How is this different from gitleaks, trufflehog or Semgrep?

Those are excellent tools, and if you have a security team you probably want them. They're built for people who already know what a finding means.

vibepatrol is built for people who don't, yet. It is a friendly first check, not a replacement:

- **Fewer, broader checks.** Not just secrets: also RLS, Firebase rules, public env prefixes, browser-side AI calls, CORS and more, all in one command.
- **Plain-English output.** Every finding says what's wrong, why it matters and how to fix it.
- **Zero setup.** `npx vibepatrol`, no config file, no install.

They work well together: vibepatrol for everyday checks while you build, gitleaks or trufflehog for history scans and many more secret formats, `npm audit` or osv-scanner for dependencies, and Semgrep for deep, custom code analysis.

## Can I use it in CI?

Yes. Run `npx vibepatrol init` to add a GitHub Actions workflow, or use the action directly:

```yaml
- uses: abdullahafaq/vibepatrol@v0.2.3
```

[docs/CI.md](CI.md) covers the action's inputs, SARIF upload to GitHub code scanning, pre-commit hooks and other CI systems.

## Can I get the results as JSON?

Yes:

```bash
npx vibepatrol --format json --output vibepatrol.json
```

Each finding has a stable `fingerprint`, and the report lists any skipped files. The other formats are `text` (the default), `sarif` (for GitHub code scanning and other SARIF tools) and `markdown` (for pull request comments and job summaries).
