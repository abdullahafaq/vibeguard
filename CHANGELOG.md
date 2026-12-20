# Changelog

All notable changes to vibepatrol are written down here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/). Rule ids (`VP001` and so on) are part of the public API: they are never renamed or reused.

## [Unreleased]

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

[Unreleased]: https://github.com/abdullahafaq/vibepatrol/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/abdullahafaq/vibepatrol/releases/tag/v0.1.0
