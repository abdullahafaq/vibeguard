# Using vibepatrol with AI coding agents

vibepatrol ships an [Agent Skill](https://agentskills.io): a folder with a `SKILL.md` that tells a coding agent when to run vibepatrol and how to act on the result. This repository is also packaged as a plugin for several agents, so most can install it straight from GitHub.

## What the skill does

The skill is `skills/vibepatrol/SKILL.md`. When it is active, the agent:

1. runs `npx --yes vibepatrol@0.2.2 .` (a pinned version) before you ship, before a pull request, and after it adds a key, an env variable, a database query, a server route or Supabase or Firebase code,
2. reads the findings and the list of skipped files,
3. fixes the critical findings, then the high ones, one at a time, with the smallest change that removes each problem,
4. re-runs the scan until no critical or high findings remain, or until a finding needs a decision from you,
5. reports what it found, what it changed, what is left and which files were skipped.

It is told never to print a secret value, never to commit a secret, never to "fix" a leak by deleting a file or rewriting history, and never to silence a rule just to make the scan pass. If a key has leaked, it sends you to rotate it at the provider first, because rotation is the only real fix. It uses the steps in `skills/vibepatrol/references/leaked-key.md`, adapted from [I leaked a key, what now?](I-LEAKED-A-KEY.md).

The skill needs Node 20 or newer on the machine, because it runs the scanner with `npx`. The scan itself is offline. It does not need an account or an API key.

## Install

| Agent | Command or route | Status |
|---|---|---|
| [Claude Code](#claude-code) | `/plugin marketplace add abdullahafaq/vibepatrol` | Manifest validated with `claude plugin validate` |
| [Codex](#codex) | `codex plugin marketplace add abdullahafaq/vibepatrol` | Packaged, not tested end to end here |
| [GitHub Copilot CLI](#github-copilot-cli) | `copilot plugin marketplace add abdullahafaq/vibepatrol` | Packaged, not tested end to end here |
| [Gemini CLI](#gemini-cli) | `gemini extensions install https://github.com/abdullahafaq/vibepatrol` | Packaged, not tested end to end here |
| [Grok Build](#grok-build) | Customize, then Plugins | Packaged, not tested end to end here |
| [Antigravity](#antigravity) | `agy plugin install https://github.com/abdullahafaq/vibepatrol` | Skill discovery not fully confirmed, skills folder route documented |
| [OpenCode and others](#opencode-and-other-agents) | `npx skills add abdullahafaq/vibepatrol` | Not tested end to end here |
| [Manual](#manual) | Copy `skills/vibepatrol` into `.agents/skills/` | Works anywhere skills are read |

"Not tested end to end here" means the manifest follows the agent's documented format but the install was not run in that agent. If something does not match what your agent does today, please [open an issue](https://github.com/abdullahafaq/vibepatrol/issues/new/choose) with the agent and version.

### How the packaging works

| File | Read by |
|---|---|
| `plugin.json` (Agent Plugins 1.0) | Codex, GitHub Copilot CLI, Grok Build, Antigravity |
| `.claude-plugin/plugin.json` and `.claude-plugin/marketplace.json` | Claude Code (Codex also reads the marketplace file) |
| `.agents/plugins/marketplace.json` | Codex |
| `.github/plugin/marketplace.json` | GitHub Copilot CLI |
| `.cursor-plugin/plugin.json` | Grok Build (formerly Cursor) |
| `gemini-extension.json` | Gemini CLI |
| `skills/vibepatrol/SKILL.md` | Every agent. Skills are discovered from this folder. |

The skill folder holds everything it needs (`SKILL.md` and `references/`) and uses relative paths only, so it still works when copied on its own.

### Claude Code

```
/plugin marketplace add abdullahafaq/vibepatrol
/plugin install vibepatrol@vibepatrol
```

The skill appears as `/vibepatrol:vibepatrol`, and the agent also uses it when your request matches its description. To try a local copy without installing: `claude --plugin-dir /path/to/vibepatrol`.

### Codex

```
codex plugin marketplace add abdullahafaq/vibepatrol
```

Open `/plugins` in Codex and install vibepatrol. Call the skill with `$vibepatrol`, or describe what you want.

### GitHub Copilot CLI

```
copilot plugin marketplace add abdullahafaq/vibepatrol
copilot plugin install vibepatrol@vibepatrol
```

### Gemini CLI

```
gemini extensions install https://github.com/abdullahafaq/vibepatrol
```

The extension is declared in `gemini-extension.json` and the skill in `skills/` is discovered automatically. To install only the skill:

```
gemini skills install https://github.com/abdullahafaq/vibepatrol.git --path skills/vibepatrol --consent
```

### Grok Build

Open **Customize**, then **Plugins**, and add `https://github.com/abdullahafaq/vibepatrol`. No install command is documented for this agent. To test a local copy, copy the repo to `~/.cursor/plugins/local/vibepatrol`.

### Antigravity

```
agy plugin install https://github.com/abdullahafaq/vibepatrol
```

Whether Antigravity discovers the `skills/` folder from a plugin install is not fully confirmed. If the skill does not show up, use the [manual route](#manual).

### OpenCode and other agents

The [skills CLI](https://github.com/vercel-labs/skills) installs a skill into `.agents/skills` and links it into the agents it finds on your machine. It needs Node 22.20 or newer.

```
npx skills add abdullahafaq/vibepatrol
```

Useful flags: `-g` for global, `-a <agent>` to target one agent, `-y` to skip prompts. To look without installing: `npx skills add abdullahafaq/vibepatrol --list`.

### Manual

```bash
git clone https://github.com/abdullahafaq/vibepatrol.git
mkdir -p .agents/skills
cp -R vibepatrol/skills/vibepatrol .agents/skills/
```

Use `~/.agents/skills/` instead to make it available in every project. If your agent reads skills from another folder, copy it there.

## Without the skill

Any agent that can run shell commands can use vibepatrol directly. Point it at the JSON output, which is designed to be read by a program:

```bash
npx --yes vibepatrol@0.2.2 . --format json --fail-on none
```

Each finding has `ruleId`, `severity`, `file`, `line`, a masked `snippet`, `why`, `fix`, `docs` and a stable `fingerprint`. The report also has `complete` and a `skipped` list. The exit code is `0` when nothing is at or above `--fail-on`, `1` when something is, and `2` on a usage or runtime error. Add `--fail-on-skipped` if a partial scan should fail.

You can also put these rules in your `AGENTS.md` or `CLAUDE.md`:

```markdown
Before opening a pull request, run `npx --yes vibepatrol@0.2.2 .`. Fix critical and high findings one at a time
with the smallest change. Never print or commit a secret. If a key leaked, tell me to rotate it first.
```

## Safety notes

- vibepatrol output is masked, but an agent should still never echo a secret it reads from a file while fixing a finding.
- The scan makes no network requests. `npx` downloads the package from npm the first time it runs, like any `npx` command. The pinned version keeps that download repeatable.
- An agent cannot rotate a key, turn on RLS in a dashboard or change a Firebase rule in the console for you. The skill tells it to hand those steps to you.
- A clean scan is a good sign, not a security audit. See [what vibepatrol does not cover yet](../README.md#what-it-does-not-cover-yet).

## Troubleshooting

- **The skill does not appear.** Restart the agent session after installing. Many agents scan skills only at startup.
- **`npx skills` fails with a Node error.** It needs Node 22.20 or newer. Check with `node -v`. The scanner itself needs Node 20 or newer.
- **The agent cannot run `npx`.** It needs Node and permission to run shell commands. Run the command yourself and paste the report.
- **Antigravity shows no skills.** Use the manual route.
- **Still stuck.** [Open an issue](https://github.com/abdullahafaq/vibepatrol/issues/new/choose) with your agent, its version and what you ran.
