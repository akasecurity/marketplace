<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/cover-dark.svg">
  <img src="assets/cover-light.svg" alt="The AKA Security marketplace, one place to install AKA Security's tools for coding agents. Illustration: an overhead sign gantry over three lanes signed ai-tc, aka-claude-tools and preflight, with lane arrows splitting off to each." width="100%">
</picture>

<p align="center">
  <a href="#the-tools"><b>The tools</b></a> &nbsp;·&nbsp;
  <a href="#install"><b>Install</b></a> &nbsp;·&nbsp;
  <a href="#version-pinning"><b>Version pinning</b></a> &nbsp;·&nbsp;
  <a href="#about"><b>About</b></a>
</p>

<h3 align="center">One place to install AKA Security's tools for coding agents.</h3>


Add the marketplace once and
install any tool your harness supports. First-party today; the manifests reference each tool's own
repository (nothing is vendored here), so a tool's own releases flow through automatically —
except **ai-tc**, whose npm source is pinned to an exact version and moves only when an
approved pull request here moves it (see [Version pinning](#version-pinning)).

From [akasecurity](https://akasecurity.io). Documentation: [akasecurity.github.io/marketplace-docs](https://akasecurity.github.io/marketplace-docs/). Each listed tool is licensed in its own repository.

## The tools

| Tool | What it does | Install handle | Status |
|---|---|---|---|
| **preflight** | An independent multi-model review crew for coding agents — two blind cross-family reads plus an independent judge that filters false positives, report-only. Plus `secure-research`: cited web research spread across several search engines. | `preflight@akasecurity` | ✅ available |
| **aka-claude-tools** | Guards for Claude Code, plus a hardened baseline: clean context, locked credentials, guarded egress. From here you install the guard hooks (command-guard, leak-guard, mcp-guard, post-guard); the whole kit installs from [its repository](https://github.com/akasecurity/aka-claude-tools). | `aka-claude-tools@akasecurity` (was `claude-tools@akasecurity`, renamed in 0.5.2) | ✅ available |
| **ai-tc** — AI Traffic Control | An open-source control plane for coding agents — intercepts prompts, tool calls, and responses, scans them against rule packs for secrets and sensitive data, then monitors, warns, redacts, or blocks before anything reaches the model. Runs entirely locally. | `ai-tc@akasecurity` | ✅ available |

## The AKA tool kits

Guards for five coding agents. Each kit stops risky commands and removes known keys and tokens from tool output.
`aka-claude-tools` installs from this marketplace, the others from their own repositories.

| Kit | For | Install |
|---|---|---|
| [aka-claude-tools](https://github.com/akasecurity/aka-claude-tools) | Claude Code | `/plugin install aka-claude-tools@akasecurity` |
| [aka-codex-tools](https://github.com/akasecurity/aka-codex-tools#install) | Codex | [two commands, then trust its hooks](https://github.com/akasecurity/aka-codex-tools#install) |
| [aka-agy-tools](https://github.com/akasecurity/aka-agy-tools#install) | Antigravity | `agy plugin install https://github.com/akasecurity/aka-agy-tools` |
| [aka-pi-tools](https://github.com/akasecurity/aka-pi-tools#install) | Pi | `pi install git:github.com/akasecurity/aka-pi-tools` |
| [aka-opencode-tools](https://github.com/akasecurity/aka-opencode-tools#install) | OpenCode | clone it and name its folder in `opencode.json` |

## Install

**Claude Code** and **Codex** read this marketplace natively — add it once, then install any tool.

Claude Code:

```
/plugin marketplace add akasecurity/marketplace
/plugin install preflight@akasecurity
/plugin install aka-claude-tools@akasecurity
/plugin install ai-tc@akasecurity
```

Codex:

```
codex plugin marketplace add akasecurity/marketplace
codex plugin add preflight@akasecurity
```

**Antigravity** (`agy`) has no marketplace mechanism — install a tool directly from its own repo:

```
agy plugin install https://github.com/akasecurity/preflight-skills
```

**Other harnesses** (Cursor, Gemini, Kimi, OpenCode, Pi): install per tool from its own repo, which
documents the exact command for each — e.g. OpenCode adds
`"preflight-skills@git+https://github.com/akasecurity/preflight-skills.git"` to `opencode.json`.
See [preflight-skills](https://github.com/akasecurity/preflight-skills) and
the [AKA tool kits](#the-aka-tool-kits).

**Standalone CLI** (no coding agent): `brew install akasecurity/tap/aka-claude-tools` or
`brew install akasecurity/tap/preflight` — see
[homebrew-tap](https://github.com/akasecurity/homebrew-tap). **ai-tc**'s CLI (bin: `aka`) is the
CLI-first alternative to the marketplace plugin above (which stays the default): install via
`curl -fsSL https://raw.githubusercontent.com/akasecurity/ai-tc/cli-latest/tools/installer/install.sh | sh`
then run `aka init` — it detects whether the Claude Code plugin is installed and offers to add it.

> Codex and Antigravity currently install **preflight** (multi-harness). `aka-claude-tools` and `ai-tc`
> are Claude Code tools; Codex, Antigravity, Pi and OpenCode each have
> [their own tool kit](#the-aka-tool-kits).

## Version pinning

<details>
<summary><b>How the ai-tc pin moves</b>, fleet tags, and break-glass merges</summary>

The `ai-tc` entry in `.claude-plugin/marketplace.json` names an **exact** npm version
(`source.version`) on the public npm registry (`source.registry`), so `/plugin install ai-tc@akasecurity`
— and the plugin auto-update pass on machines that have it on — resolves to that version rather
than to whatever npm's `latest` tag points at. A new ai-tc release reaches marketplace users only
when an approved pull request here advances the pin; the release bot opens that pull request after
verifying the release's provenance, and the pull request is the audit trail. (The pin exists from
`fleet-v2` / today's `main` onward — `fleet-v1` predates it and its ai-tc entry is unpinned.)

Each merged pin change also gets the next `fleet-v<N>` tag, cut automatically at its commit. Tags
are immutable once pushed: a release cuts the **next** tag and never re-points an existing one.
Managed fleets either follow `main`, which moves only through an approved pull request, or
register this marketplace at a `fleet-v<N>` tag and move only when their own configuration names a
later one.

The one exception is break-glass: a few organization owners can merge past the `main` ruleset's
approval and `validate` requirements when nobody else with write access is reachable, for example to roll a bad
release back. An automated audit of `main` opens an issue for each commit that reached it without an
approved pull request whose final head passed `validate`. The audit runs from the pushed
commit, so a push that bypasses the `main` ruleset can also change, disable or remove it; that push
is then audited by the changed copy, or not at all, and no later run looks at it again. If the merge
moved the ai-tc pin, its `fleet-v<N>` tag also records it: `approver: none` and who merged it;
`approver: unknown` and who merged it, when an approval cannot be confirmed or told from the final head's
pusher's own; or a note that `validate` had not passed on the final head.

`preflight` and `aka-claude-tools` still float on their default branches.

</details>

## About

First-party marketplace for [AKA Security](https://akasecurity.io) — security tooling and safe
defaults for coding agents. The `plugins.json` registry index is machine-readable and structured so
the marketplace can open to community submissions later without a rewrite. Community-health files
(Code of Conduct, Contributing, Security) are inherited from the
[akasecurity/.github](https://github.com/akasecurity/.github) org defaults.
