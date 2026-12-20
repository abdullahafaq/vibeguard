---
name: vibepatrol
description: Use before shipping, before opening a pull request, and right after the AI adds an API key, environment variable, Supabase or Firebase code, a database query, or a server route. Runs the offline vibepatrol security scanner, then fixes the critical and high findings one at a time with the smallest change. Catches hardcoded and publicly exposed secrets, committed .env files, AI SDKs called from the browser, Supabase tables without Row Level Security, open Firebase rules, SQL injection, open CORS and debug mode left on. Never prints secret values and walks through key rotation when a key has leaked.
license: MIT
---

# vibepatrol

A safety check for apps built with AI. It runs on this machine, makes no network requests and masks every secret in its output. Use it as a gate: scan, fix what matters, scan again.

## When to run it

- Before the user ships, deploys or opens a pull request.
- After you add or change an API key, an env variable, auth code, a database query, a server route, or Supabase or Firebase setup.
- When the user asks "is this safe to ship?". Tell them a clean scan is a good sign and not a security audit.

## Steps

1. Run the pinned version from the project root. Node 20 or newer is required.

   ```bash
   npx --yes vibepatrol@0.2.2 . --fail-on none --no-color
   ```

   Use `--format json` if you want to parse the result. Each finding has a rule id, severity, file, line, a masked snippet, `why`, `fix` and a `fingerprint`.
2. Read the summary line and the list of skipped files. If any file was skipped (too large, unreadable or an unsupported text encoding), say so in your report. Never describe the project as clean when files were skipped.
3. Fix findings in order: critical, then high. Take them one at a time.
   - Make the smallest change that removes the problem. Do not refactor around it.
   - Run `npx --yes vibepatrol@0.2.2 explain <RULE_ID>` when you need the full reasoning or a before and after example.
   - Medium and low findings: list them for the user and fix them only if asked.
4. Re-run the scan after each fix. Stop when no critical or high findings remain, or when a finding needs a decision from the user.
5. Report: what was found, what you changed, what remains and why, and which files were skipped.

## Rules you must follow

- Never print, log, echo or paste a secret value, not even a masked-looking one you reconstructed. Refer to findings by rule id, file and line.
- Never commit a secret. Never move a secret into a file that is tracked by git, a file the browser loads or a variable with a public prefix (`NEXT_PUBLIC_`, `VITE_`, `EXPO_PUBLIC_`, `REACT_APP_`).
- Do not delete the finding's file or rewrite git history as the fix. Neither makes a leaked key safe.
- Do not silence a rule with `--ignore` or `.vibepatrolignore` to make the scan pass. Only do this when the user confirms it is a false positive, and say what you added.
- If a fix needs a change in a dashboard (turn on RLS, rotate a key, change a Firebase rule in the console), tell the user the exact step. You cannot do it for them.

## If a key has leaked

A key in code that was committed, pushed, deployed or shipped to the browser is leaked. Rotating it is the only real fix, and it comes before any code cleanup. Follow [references/leaked-key.md](references/leaked-key.md): tell the user to rotate at the provider first, then move the new key to a server-only env variable, redeploy, check usage and billing, and only then clean git history.

## Rule reference

See [references/rules.md](references/rules.md) for every rule, its severity and the usual fix.

## Exit codes

`0` nothing at or above `--fail-on` (default `high`), `1` findings at or above it, `2` usage or runtime error. Use `--fail-on none` when you only want a report.

## More

Full docs: https://github.com/abdullahafaq/vibepatrol
