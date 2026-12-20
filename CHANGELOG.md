# Changelog

All notable changes to vibepatrol are written down here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/). Rule ids (`VP001` and so on) are part of the public API: they are never renamed or reused.

## [Unreleased]

## [0.2.2] - 2026-12-21

### Fixed

- UTF-16 files without a BOM are now detected and read, so a key in one is no longer missed. They used to be listed as an unsupported text encoding.
- VP011 no longer says `.gitignore` does not cover `.env` files when a nested `.gitignore` covers the `.env` file in its own folder. Each `.env` file is now checked against the `.gitignore` files that apply to it.
- A key that looks live in a Markdown or text document (`README.md`, `.md`, `.mdx`, `.txt`) is now high instead of critical, with a message saying it was found in documentation and to rotate it if it is real. It stays critical in code.
- VP009 no longer flags SQL that only has a number or another string literal appended, such as `"select * from t where a = " + 1`.
- VP016 skips Stripe publishable keys (`pk_test_` and `pk_live_`), which are meant to be public.
- VP016 skips a value that is just the word or a label for it, such as `{ secret: 'password' }` or `{ password: 'PasswordField' }`.
- VP010 no longer flags `eval` that appears inside a string literal. It still flags real calls, including ones inside a template literal's `${}`.
- VP018 now handles a Prisma model written on one line, such as `model Post { id Int @id }`.

### Changed

- The FAQ now says text files over 20 MB are skipped, not files over 1 MB.
- The README lists "Grok Build (formerly Cursor)".
- The issue templates use `0.2.2` as the example version.
- The GitHub Action, the agent skill, the manifests and the docs pin vibepatrol 0.2.2.

## [0.2.1] - 2026-12-21

### Changed

- Releases are published with npm trusted publishing: npm verifies the GitHub release workflow directly, so no npm token is stored anywhere. Provenance is still attached to every release.
- The GitHub Action, the agent skill and the docs pin vibepatrol 0.2.1.

## [0.2.0] - 2026-12-21

### Added

- **Skipped-file reporting.** vibepatrol no longer says a project is clean when it could not read part of it. Files that are too large, unreadable or in an unsupported text encoding are listed in the text, JSON, SARIF and Markdown reports.
- `--fail-on-skipped` to exit with code 1 when any file was skipped.
- `--force` to let `--output` overwrite an existing file. Without it, `--output` now refuses to overwrite.
- JSON reports gain `complete`, `skipped` and a stable `fingerprint` on every finding. SARIF results carry a partial fingerprint so code scanning tracks alerts across commits.
- Four new rules:
  - `VP015` Database password hardcoded in a connection string
  - `VP016` Hardcoded password or secret in a variable
  - `VP017` Supabase policy that lets everyone in
  - `VP018` ORM table without Row Level Security (Drizzle and Prisma)
- More secret formats in `VP001`: Stripe test keys and webhook secrets, GitHub fine-grained tokens, Supabase secret keys, Resend, SendGrid, npm and Hugging Face tokens.
- Secret rules now read text files up to 20 MB, so a key in a large file is not missed. Larger files are reported as skipped.
- An Agent Skill (`skills/vibepatrol`) with a rule reference and leaked-key steps, and plugin manifests for Claude Code, Codex, GitHub Copilot CLI, Gemini CLI, Grok Build, Antigravity and the skills CLI. See [docs/AGENTS.md](docs/AGENTS.md).
- A release workflow that publishes to npm with provenance.
- A roadmap ([docs/ROADMAP.md](docs/ROADMAP.md)).

### Changed

- **Accuracy fixes** across the rule set: fewer false positives on placeholder values, documentation and example files, `.gitignore` handling that follows nested and parent `.gitignore` files in monorepos, UTF-16 text files are read correctly, and commented-out Firebase rules are no longer treated as live. Severity now follows the real exposure.
- The GitHub Action is pinned to the vibepatrol version it was released with, instead of `@latest`, and fails on skipped files by default (`fail-on-skipped: true`).
- CI runs on Linux, macOS and Windows.
- New logo and branding (a radar sweep in orange), replacing the shield with a tick.
- README and docs rewritten.

## [0.1.0] - 2026-12-20

The first release.

### Added

- `vibepatrol [path]` and `vibepatrol scan [path]` to scan a project, with readable, colour-coded output that explains what is wrong, why it matters and how to fix it.
- `vibepatrol explain <RULE_ID>` for the full write-up of any rule.
- `vibepatrol rules` to list every rule.
- `vibepatrol init` to add a GitHub Actions workflow and show how to add a pre-commit hook. It never overwrites existing files.
- Fourteen rules:
  - `VP001` Secret key hardcoded in code
  - `VP002` Secret exposed through a public env variable
  - `VP003` .env file can end up on GitHub
  - `VP004` AI SDK called straight from the browser
  - `VP005` Supabase table without Row Level Security
  - `VP006` Supabase service role key used in browser code
  - `VP007` Firebase rules let anyone read or write
  - `VP008` CORS open to every website
  - `VP009` SQL built by gluing strings together
  - `VP010` Code that runs or renders untrusted input
  - `VP011` Missing or thin .gitignore
  - `VP012` Weak or hardcoded auth secret
  - `VP013` Debug mode left on
  - `VP014` Private key or credentials file in the project
- Output formats: `text`, `json`, `sarif` (SARIF 2.1.0 for GitHub code scanning) and `markdown`.
- Options: `--format`, `--output`, `--fail-on`, `--ignore`, `--no-color`, `--quiet`, `--help`, `--version`.
- `.vibepatrolignore` for skipping files and folders with gitignore-style patterns.
- Secrets are always masked in output.
- A composite GitHub Action (`abdullahafaq/vibepatrol@v0`) with SARIF upload.
- Docs: rules reference, CI guide, "I leaked a key, what now?", FAQ and architecture guide.

[Unreleased]: https://github.com/abdullahafaq/vibepatrol/compare/v0.2.2...HEAD
[0.2.2]: https://github.com/abdullahafaq/vibepatrol/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/abdullahafaq/vibepatrol/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/abdullahafaq/vibepatrol/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/abdullahafaq/vibepatrol/releases/tag/v0.1.0
