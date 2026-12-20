## What this changes

<!-- One or two sentences. Link the issue if there is one: "Fixes #12". -->

## Why

<!-- The problem this solves. For a new rule: what real mistake does it catch? -->

## Checklist

- [ ] `npm run lint`, `npm run typecheck`, `npm test` and `npm run build` all pass
- [ ] New or changed behaviour has tests
- [ ] Docs are updated (`README.md`, `docs/RULES.md`, `CHANGELOG.md`) if anything user-facing changed
- [ ] No real secrets anywhere, including tests (build secret-shaped strings at runtime, see `CONTRIBUTING.md`)
- [ ] No new runtime dependencies

### For a new or changed rule

- [ ] The rule has a clear `why` and `fix` written for a beginner
- [ ] Tests cover at least one true positive and one look-alike that must **not** be flagged
- [ ] I ran it against a real project and checked for false positives
