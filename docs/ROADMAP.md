# Roadmap

Where vibepatrol is going. Items are grouped by release theme, not promised dates. Each item is marked done or planned, checked against the code of the current release (0.2.0). Ideas and priorities are welcome as [issues](https://github.com/abdullahafaq/vibepatrol/issues).

The direction stays the same throughout: a friendly, offline first check for people building with AI, that works alongside the specialist tools and does not try to replace them.

## 0.2 Accuracy (done)

- [x] Fewer false positives in the secret rules (placeholder and example values, documentation and example files).
- [x] `.gitignore` handling that follows nested and parent `.gitignore` files, so monorepo subfolders are judged correctly.
- [x] Severity that follows the real exposure (a committed `.env` is critical, an uncovered one is high).
- [x] New detections: database URLs with passwords, hardcoded password variables, open Supabase policies, ORM tables without RLS, and more secret formats.
- [x] Text files up to 20 MB are read by the secret rules.

## 0.3 Trust (done in 0.2.0 where marked)

- [x] The GitHub Action is pinned to the exact vibepatrol version it was released with.
- [x] Skipped files are reported in every format, and a scan never says "clean" when it could not read a file.
- [x] `--fail-on-skipped`, enabled by default in the Action.
- [x] Stable `fingerprint` on every finding in JSON and SARIF.
- [x] `--output` refuses to overwrite a file unless `--force` is given.
- [x] CI runs on a matrix of operating systems.
- [x] Release workflow with npm provenance.
- [x] Agent Skill and plugin manifests for Claude Code, Codex, Copilot CLI, Gemini CLI, Grok Build, Antigravity and the skills CLI.

## 0.5 Depth (planned)

- [ ] Git history scanning with `--history`, so a key deleted last week is still found.
- [ ] Baselines and "only new findings", so an existing project can adopt vibepatrol without fixing everything on day one.
- [ ] A config file (`vibepatrol.config.json`) for severity overrides, ignores with reasons and custom ignore paths.
- [ ] Real code parsing for the SQL injection, XSS and browser-side detection rules, replacing today's pattern matching and path heuristics.

## 0.8 Breadth (planned)

- [ ] Opt-in dependency check against [OSV](https://osv.dev). Off by default, because it needs the network and vibepatrol is offline by default.
- [ ] More Supabase and Firebase checks (storage buckets, edge functions, auth settings in config files).
- [ ] Checks for more frameworks and hosting setups.
- [ ] Security header checks.
- [ ] Source map exposure checks.
- [ ] Understand the project layouts that Lovable, Bolt and v0 generate.
- [ ] `--fix` for changes that are always safe, such as adding lines to `.gitignore`.
- [ ] An HTML report.
- [ ] A pre-commit installer (`vibepatrol init` currently prints how to add a hook; it does not install one).

## 1.0 Stable (planned)

- [ ] A public benchmark with detection rates and false-positive rates, published with the corpus and method so anyone can reproduce it.
- [ ] Stable, documented formats for config and output, with a compatibility promise.
- [ ] A documentation site.
- [ ] An independent security review of vibepatrol itself.

## Not planned

- Sending code or findings to a server. vibepatrol will stay offline by default, and anything that needs the network will be opt-in and clearly labelled.
- A hosted service or account.
- Replacing gitleaks, trufflehog, Semgrep or a dependency scanner. The goal is to be the friendly first check next to them.
