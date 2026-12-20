# Running vibepatrol in CI and git hooks

Running vibepatrol by hand is good. Running it on every push is better, because you'll forget, and the AI writing half your code won't remember either.

- [GitHub Action](#github-action)
- [SARIF and GitHub code scanning](#sarif-and-github-code-scanning)
- [A job summary in Markdown](#a-job-summary-in-markdown)
- [Pre-commit hook](#pre-commit-hook)
- [Other CI systems](#other-ci-systems)
- [Exit codes](#exit-codes)

## The quickest way: `vibepatrol init`

From the root of your project:

```bash
npx vibepatrol init
```

This adds a workflow at `.github/workflows/vibepatrol.yml` and prints how to add a pre-commit hook. It never overwrites a file that already exists, so it's safe to run twice. Commit the new file and you're done.

If you'd rather write the workflow yourself, read on.

## GitHub Action

Add this to `.github/workflows/vibepatrol.yml`:

```yaml
name: vibepatrol

on:
  push:
  pull_request:

permissions:
  contents: read
  security-events: write # lets the action upload results to code scanning
  actions: read          # needed by the SARIF upload on private repos

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: abdullahafaq/vibepatrol@v0.2.1
```

Pin the action to a release tag, as above, so a new release never changes your build unannounced. That's it. On every push and pull request it will:

1. scan the repo and write `vibepatrol.sarif`,
2. upload it to GitHub code scanning, so findings show up in the **Security** tab and inline on pull requests,
3. print the normal readable report in the job log, and fail the job if anything is **high** or worse, or if a file could not be fully checked.

### Inputs

| Input | Default | What it does |
|---|---|---|
| `path` | `.` | Folder to scan, relative to the repo root. |
| `fail-on` | `high` | Fail the job if there's a finding at or above this severity. One of `critical`, `high`, `medium`, `low`, `none`. |
| `fail-on-skipped` | `true` | Fail the job if any file could not be fully checked (too large, unreadable or an unsupported text encoding), so a partial scan is never mistaken for an all-clear. Set to `false` to only warn. |
| `sarif` | `true` | Write `vibepatrol.sarif` and upload it to GitHub code scanning. Set to `false` to skip. |

Example with every input set:

```yaml
      - uses: abdullahafaq/vibepatrol@v0.2.1
        with:
          path: apps/web
          fail-on: critical
          fail-on-skipped: false
          sarif: false
```

### Things worth knowing

- Each release of the action runs the exact vibepatrol version it was released with, so pinning the action pins the scanner. To get newer rules, bump the action tag. For other CI systems, see [Other CI systems](#other-ci-systems).
- It needs Node 20 or newer on the runner. GitHub-hosted runners already have it. On a self-hosted runner, add `actions/setup-node` before it.
- A release tag such as `@v0.2.1` is fixed. For the strongest guarantee, use a full commit SHA instead of a tag.

## SARIF and GitHub code scanning

SARIF is a standard JSON format for static analysis results. GitHub reads it and turns each finding into a code scanning alert with the file, line and rule explanation.

A few rules from GitHub's side:

- **Public repos:** works out of the box.
- **Private repos:** code scanning needs GitHub Code Security (part of GitHub Advanced Security) to be enabled. Without it the upload step can't do anything. The action lets that step fail without failing the job, so you still get the readable report and the pass/fail check. Set `sarif: false` to skip the upload and the warning.
- **Pull requests from forks** get a read-only token, so the upload can't write alerts. Same as above: the job carries on, and you can set `sarif: false` if the warning bothers you.

You can also produce SARIF yourself:

```bash
npx vibepatrol --format sarif --output vibepatrol.sarif
```

`--output` will not overwrite an existing file unless you add `--force`. Each result carries a fingerprint, so GitHub can follow an alert as the code around it moves.

## A job summary in Markdown

The `markdown` format is made for pull request comments and job summaries. To add a summary to any GitHub Actions run:

```yaml
      - name: vibepatrol summary
        run: npx --yes vibepatrol . --format markdown --fail-on none >> "$GITHUB_STEP_SUMMARY"
```

`--fail-on none` means this step only reports. Let a separate step (or the action) decide whether the job fails.

## Pre-commit hook

Catch problems before they ever reach GitHub. The hook scans the whole project, which takes a moment for a typical app.

### Plain git hook

No extra tools needed. From the root of your repo:

```bash
cat > .git/hooks/pre-commit <<'EOF'
#!/bin/sh
npx --yes vibepatrol . --fail-on high --quiet
EOF
chmod +x .git/hooks/pre-commit
```

Now `git commit` stops if vibepatrol finds anything high or critical. To skip it once (you'd better have a reason), use `git commit --no-verify`.

Files in `.git/hooks` aren't shared when someone clones the repo. If you want the whole team to get the hook, use husky.

### husky

[husky](https://typicode.github.io/husky/) keeps hooks in the repo so everyone gets them.

```bash
npm install --save-dev husky vibepatrol
npx husky init
echo "npx vibepatrol . --fail-on high --quiet" > .husky/pre-commit
```

Installing vibepatrol as a dev dependency means the hook runs the version in your lockfile and doesn't download anything on each commit.

## Other CI systems

Anything that can run Node 20+ can run vibepatrol. The exit code does the work: `0` passes, `1` fails.

**GitLab CI**

```yaml
vibepatrol:
  image: node:22
  script:
    - npx --yes vibepatrol@0.2.1 . --fail-on high --fail-on-skipped
```

**A pinned version in any CI**

```bash
npx --yes vibepatrol@0.2.1 . --fail-on high --fail-on-skipped
```

**Save a report as a build artefact**

```bash
npx --yes vibepatrol@0.2.1 . --format json --output vibepatrol.json --force --fail-on none
```

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Nothing at or above the `--fail-on` level. |
| `1` | At least one finding at or above the `--fail-on` level (default `high`), or `--fail-on-skipped` was set and a file was skipped. |
| `2` | Usage or runtime error, like an unknown flag or a path that doesn't exist. |

Use `--fail-on none` when you only want a report and never a failure.
