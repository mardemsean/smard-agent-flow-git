---
Version: 0.9.0
Website: https://github.com/mardemsean/smaf
Changelog: https://github.com/mardemsean/smaf/blob/main/NEWS.md
Copyright: 2026 Sean Mardem and SMard Labs®️
---

<!-- doc-audience: human, preserve-voice -->

<div align="center">

<h1>SMard Agent Flow</h1>

<p><b><i>From Discomfort to Production</i></b></p>

<p>
A human-led software workflow for the age of autonomous agents.<br>
It connects creative exploration to the tool that runs your tasks, so that
development, even when it runs autonomously, still reflects human choices.
</p>

<p>
<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT"></a>
<img src="https://img.shields.io/badge/status-in%20elaboration-orange" alt="Status: in elaboration">
<img src="https://img.shields.io/badge/harnesses-12%20vendors-555555" alt="Harnesses: 12 vendors">
</p>

<p>
<a href="MISSION.md">Mission</a> ·
<a href="#start-here">Start here</a> ·
<a href="#why-this-exists">Why</a> ·
<a href="#what-it-actually-does">What it does</a> ·
<a href="#the-cycle">The cycle</a> ·
<a href="#honest-about-state">State</a> ·
<a href="#get-started">Get started</a> ·
<a href="#method-docs-canonical-sources">Docs</a> ·
<a href="#attribution-and-license">License</a> ·
<a href="#how-to-cite">Cite</a> ·
<a href="#author">Author</a>
</p>

</div>

---

SMard Agent Flow accompanies a person from a discomfort that still has no
language (something wrong in the world, a curiosity, a half-seen opportunity)
all the way to the observed effects of real software in use, without ever
forcing that discomfort into a form before it is ready.

## At a glance

| | |
| --- | --- |
| **The problem** | Spec kits and agentic flows assume the idea is already finished, and leave the human to brief, supervise, or approve. |
| **What you get** | A cycle from exploration to observation that you can enter anywhere, documents elaborated in view, and three distinctions that never collapse. |
| **How it ships** | A plugin for coding-agent harnesses: thirteen namespaced skills and two read-only agents, plus the short entry command `/smard-agent-flow`. Created in Claude Code; today it operates in harnesses of twelve vendors. |
| **Who it is for** | People who build software with autonomous coding agents and want to stay at the origin of the choice. |
| **What it does not do** | Replace your executor, install hooks or MCP servers, activate automations, or change any repository's review, merge, or deploy policy. |

## Start here

- **You have an idea that is still hard to name.** [EXPLORE](explore.md)
  follows it from the first discomfort through the decision to pursue it,
  set it aside or let it go.
- **You want to know why the method exists.** In [Mission](MISSION.md),
  the author recounts what the sessions reported and what an audit of
  the repositories actually found.
- **You want to try the plugin.** [Get started](#get-started) gives you
  the install routes. The [plugin guide](plugin/README.md) explains how
  to check the installation in your harness.
- **You need to know what governs a change.** The
  [document map](INDEX.md#find-the-right-document) takes you from a
  requirement to its decisions. For the method itself, read
  [its specification](specs.md) and the
  [founding decision about the executor](adrZERO.md).
- **You are handing work to another session.** Read
  [Continuity before compaction or a session fork](docs/production-workflow/SESSION-MEMORY.md#3-continuity-before-compaction-or-a-session-fork)
  to see what the source records and what the successor must recover.

## Why this exists

Every spec-kit and agentic flow quietly assumes the idea is already finished.
They hand the human one of three roles: supply the briefing, supervise the
commands, approve the merge. Each is a cage. Each starts *after* the hardest and
most human part is already over.

But software begins before the requirement — in brainstorming, exploration,
ideation, prototyping. That creative pre-flight is exactly what the kits skip.
And here is the twist that matters most now: when a machine can write the code,
the code stops being scarce. The scarce thing becomes the *choice*. The
pre-flight is the one stage that guarantees development, even when it runs
autonomously, still reflects human will, ideas, and choices.

So the developer changes what they are. They stop being a programmer and become
a **systems engineer** — the holder of intent, boundaries, and consequences, who
delegates the typing. The origin of the thing, not an input to it. The method's
word for that human is `HOMUS-FIATIVUM`: the source of the creative *let it be*.

## What it actually does

SMard Agent Flow connects creative work to spec-driven and task-driven execution
without replacing your executor. Point it at Spec Kit, OpenSpec, or whatever
runs your tasks; it feeds that executor intent a human actually ratified, and
brings the results back into the product's cycle.

### The cycle

It gives you a cycle you can enter anywhere:

![Five calm steps from idea to verified delivery (hand-drawn SMardCaliDraw overview)](docs/assets/method-at-a-glance-handdrawn.png)

*Editable source: [method-at-a-glance-handdrawn.smardcalidraw](docs/assets/method-at-a-glance-handdrawn.smardcalidraw).*

![Five pillars behind SMard Agent Flow (architecture mind map)](docs/assets/method-mind-map.png)

> exploration & ideation ↔ prototyping → intent synthesis → preflight → decisions
> & specs → tasks under a mandate → implementation & PR → review & merge →
> delivery → observation → new exploration

No ceremony is mandatory. A mature initiative can start further along. Pausing,
incubating, or deciding not to build are legitimate endings. A repository, a
product name, a branch — none of them are required to think.

### Three distinctions that never collapse

What makes it trustworthy is what it refuses to blur. Three distinctions are
load-bearing and never collapse:

| Distinction | What it protects |
| --- | --- |
| **draft ≠ presented ≠ ratified** | A draft never authorizes its own execution. |
| **merge ≠ approval ≠ deploy ≠ observed benefit** | Green CI is not success in production. |
| **evidence ≠ inference ≠ hypothesis ≠ observation** | A simulation is never mistaken for a measured fact. |

### Documents born in view

Every document is born in view: the agent names its purpose in chat, shows its
substantive content, and keeps gaps and disagreements visible. Silence, a file's
existence, and a merge never ratify the agent's interpretation. Autonomy is real
but bounded — the agent runs inside a mandate and stops when it would exceed it.

### When a decision crosses a session fork

Suppose you ask the next session to compare two ways of recovering
unfinished work. You want to read the comparison before deciding
whether to implement either one.

Before the fork, you invoke handoff `WRITE` in the source session.
The successor uses `READ`, checks the record against the current
checkout and tells you which task it recovered. The comparison is
the work you handed over. Even if the successor can already see
which option it prefers, the choice to implement it is still yours.
[How the two sessions account for the handoff](docs/production-workflow/SESSION-MEMORY.md#3-continuity-before-compaction-or-a-session-fork).

## Honest about state

The method is in elaboration. Some pieces are **proposed, not built**, and this
README says so plainly: the precompact hook and automatic session recovery are
not implemented, and the Spec Kit integration is a future investigation that
installs or modifies nothing yet. The documents here do not activate automations
or change any repository's review, merge, or deploy policy.

| Piece | State | Source |
| --- | --- | --- |
| The method documents | In elaboration: design authorized for elaboration; operational details proposed where no explicit decision exists | [METHODOLOGY.md](METHODOLOGY.md) |
| Plugin and marketplace | Packaged: thirteen skills and two read-only agents; no hooks, no MCP servers | [plugin/README.md](plugin/README.md) |
| Harnesses | In operation in harnesses of twelve vendors (statement of the operator, 2026-11-14). The installers of this release set it up for thirteen targets, among them Claude Code, Kimi Code, JetBrains Junie, IBM Bob, Hermes, Grok, Cursor, Windsurf, Codex, Antigravity, Kilo, OpenCode and Copilot | [plugin/README.md](plugin/README.md) |
| Installers (Windows setup, ZIP, Node.js) | First release: checked on Linux and under Wine, then run on a real Windows machine; the setup offers a picker of harnesses. winget manifest prepared, not submitted | [plugin/README.md](plugin/README.md) |
| Precompact hook and automatic session recovery | Not implemented | [specs.md](specs.md), [SESSION-MEMORY.md](docs/production-workflow/SESSION-MEMORY.md) |
| Spec Kit integration | Future investigation; installs or modifies nothing yet | [specs.md](specs.md) |
| GitHub Actions checks named in the workflow | Interface design only; no such jobs exist in this repository | [specs.md](specs.md) |
| Review, merge, and deploy policy | Unchanged by the method: the design activates no automation and configures no branch protection, environments, or merge queue | [WORKFLOW.md](docs/production-workflow/WORKFLOW.md), [RULES.md](RULES.md) |

## Get started

### Install

SMard Agent Flow is not tied to one harness. It was created in Claude Code and
today operates in harnesses of twelve vendors. The installers of this release
are for Windows and let you pick your harness: Claude Code, Kimi Code,
JetBrains Junie, IBM Bob, Hermes Agent, Grok, Cursor, Windsurf, OpenAI Codex,
Antigravity (Gemini), Kilo Code, OpenCode and GitHub Copilot.

**Prerequisite for release attestation verification:** Install and sign in to [GitHub CLI (`gh`)](https://cli.github.com/) (`winget install --id GitHub.cli`, then `gh auth login --hostname github.com`) before running the `gh release verify-asset` commands below.

**The short way.** Download `SMardAgentFlow-Setup-<version>.exe` from the
[latest release](https://github.com/mardemsean/smaf/releases/latest)
into a private directory on a local fixed drive writable only by your user account (and OS administrators, with no symlinks or junctions in its path), set `$version` to the exact release version you downloaded (for example `$version = "0.9.0"`) and `$exePath` to that downloaded installer's absolute path (for example `$exePath = "$env:LOCALAPPDATA\smaf-stage\SMardAgentFlow-Setup-$version.exe"`), verify its GitHub release attestation (`gh release verify-asset "v$version" "$exePath" --repo github.com/mardemsean/smaf`), and launch `& "$exePath"` only when `$? -and $LASTEXITCODE -eq 0`. The setup lists the harnesses it finds on your computer
(already ticked); confirm or adjust, and it installs the plugin into each one
you keep. It asks for no administrator password and only copies files into
your own settings folders. Then open a new session of the harness and invoke
the `smard-agent-flow` skill (in Claude Code: `/smard-agent-flow`).

| Other ways | How |
| --- | --- |
| Inside Claude Code | Add the marketplace and install the plugin (the two commands below). |
| Node.js | Set `$version` (`$version = "0.9.0"` in PowerShell or `version="0.9.0"` in POSIX `sh`), `$privateDir` (your private owner-only local folder), `$tgzPath` (the downloaded tarball's absolute path inside `$privateDir`), and `$nodeExe` (your trusted local Node.js binary path, e.g. `"C:\Program Files\nodejs\node.exe"` on Windows or `nodeExe="/usr/bin/node"` on POSIX), verify `gh release verify-asset "v$version" "$tgzPath" --repo github.com/mardemsean/smaf` (`$? -and $LASTEXITCODE -eq 0`), create a fresh empty `"$privateDir\unpacked"` folder (`$null = New-Item -ItemType Directory -Path "$privateDir\unpacked" -ErrorAction Stop`, confirming creation succeeded) before extracting `"$tgzPath"` (`tar -xzf "$tgzPath" -C "$privateDir\unpacked"`) and confirming `tar` exits `0`, then invoke `& "$nodeExe" "$privateDir\unpacked\package\packaging\npm\smard-agent-flow.js"` on Windows PowerShell (`version="0.9.0" && gh release verify-asset "v$version" "$tgzPath" --repo github.com/mardemsean/smaf && mkdir "$privateDir/unpacked" && tar -xzf "$tgzPath" -C "$privateDir/unpacked" && "$nodeExe" "$privateDir/unpacked/package/packaging/npm/smard-agent-flow.js"` on POSIX `sh`; sets up Claude Code — details in [plugin/README.md](plugin/README.md)) |
| ZIP | Download `smard-agent-flow-<version>-windows.zip` from the release, to an explicit `$zipPath` inside a private owner-only local directory `$privateDir` on a fixed drive (no symlinks, junctions, or `%` characters), set `$version` to that downloaded release version (e.g. `"0.9.0"`), verify `gh release verify-asset "v$version" "$zipPath" --repo github.com/mardemsean/smaf` (`$? -and $LASTEXITCODE -eq 0`) before extraction, extract `"$zipPath"` into a **fresh, empty** subdirectory `"$privateDir\unpacked"`, confirm extraction succeeded without errors, and invoke the PowerShell installer directly without `cmd.exe` via `pwsh -NoProfile -ExecutionPolicy Bypass -File "$privateDir\unpacked\smard-agent-flow-$version-windows\files\packaging\install-harness.ps1" -All` when PowerShell 7 (`pwsh`) is installed, or `powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$privateDir\unpacked\smard-agent-flow-$version-windows\files\packaging\install-harness.ps1" -All` on Windows PowerShell 5.1 when `pwsh` is not installed (or `-Harness <id>` for a single harness) (every detected harness) or the `Install-<harness>.cmd` of your choice. |
| winget | Manifest prepared as `SMardLabs.SMardAgentFlow`; not yet in the winget community repository. |

```text
/plugin marketplace add mardemsean/smaf
/plugin install smard-agent-flow@smard-agent-flow-marketplace
```

While the repository is private, the downloads and these commands use your
GitHub access. Every route, how to remove the plugin, the ROOT rule the skills
follow, and the verification and release steps are in
[plugin/README.md](plugin/README.md).

### Verify a clone

From the repository root, use PowerShell 7 to check the method documents
against the copies bundled with the plugin. The command lists missing,
changed or extra files. With `-Check`, it leaves the files in place.

```powershell
pwsh -NoProfile -File ./plugin/sync-method.ps1 -Check
```

To run that comparison together with the static plugin and marketplace
checks, use the test script.

```powershell
pwsh -NoProfile -File ./plugin/test.ps1
```

## Method docs (canonical sources)

| Document | What it holds |
| --- | --- |
| [METHODOLOGY.md](METHODOLOGY.md) | Intent and the articulation of the cycle. |
| [RULES.md](RULES.md) | The human-agent working rules. |
| [Documentary contract](docs/production-workflow/DOCUMENTARY-CONTRACT.md) | Who prepares, reads and ratifies a record, and what each needs to see. |
| [WORKFLOW.md](docs/production-workflow/WORKFLOW.md) | The decision tree, states, passage criteria, and GitHub integration contract. |

---

If you build with autonomous agents and you have felt the quiet wrongness of
being treated as a briefing machine for your own ideas — this is the flow that
puts you back at the origin. Try an exploration. Bring a discomfort. Keep the
choice.

---

## Attribution and license

> [!NOTE]
> **Disclaimer.** The documentary part of this method that covers the workflow
> for Git and CI/CD was heavily inspired by GitHub's Spec-Driven Development
> workflow documentation, published with
> [GitHub Spec Kit](https://github.com/github/spec-kit)
> ([spec-driven.md](https://github.com/github/spec-kit/blob/main/spec-driven.md),
> [documentation site](https://github.github.com/spec-kit/)).

SMard Agent Flow is an independent work of SMard Labs. It is not affiliated
with, endorsed by, or sponsored by GitHub; "GitHub" and "Spec Kit" are named
here only to credit the source. This attribution is about the documents: it does
not mean that Spec Kit is installed or integrated (see
[*Honest about state*](#honest-about-state)).

Spec Kit was not the only reading. The documentary review behind the method
covered six public repositories: Spec Kit, OpenSpec, BMAD-METHOD, the GitLab
handbook, Google's engineering practices documentation, and a guide to
test-driven development. [REFERENCIAS.md](REFERENCIAS.md) lists them as ABNT
references, with the commit of each snapshot and the evidence of the review.
The [continuing register](REFERENCIAS.md#continuing-register) credits later
work as well. Each entry says what the project contributed, including the
alternatives we examined and set aside. The routing in *Start here* draws on
Jingtao Xu’s [literate-org README](https://github.com/jingtaozf/literate-agent/blob/2ee10f23ce1c6a4dc00c421f3b297ad2208986e9/literate-org/README.org#where-to-start).

Because of that origin, this repository inherits the license declared by the
source repository, the MIT License, by decision of the rights holder on
2026-11-13. [LICENSE](LICENSE) carries the license text and keeps GitHub's
copyright notice next to ours.

## How to cite

GitHub shows a **Cite this repository** button on the repository page, fed by
the file `CITATION.cff`; the button gives APA and BibTeX. The other formats are
written out here.

**ABNT (NBR 6023)**

> MARDEM, Sean. **SMard Agent Flow**: from discomfort to production. Version
> 0.9.0. Natal: SMard Labs, 2026. Available at:
> https://github.com/mardemsean/smaf. Accessed on: 14 Nov. 2026.

Replace the date after "Accessed on:" with the day you consulted the repository.
In the text, under NBR 10520: (Mardem, 2026) or Mardem (2026).

| Style | Reference |
| --- | --- |
| APA 7 | Mardem, S. (2026). *SMard Agent Flow: From discomfort to production* (Version 0.9.0) [Computer software]. SMard Labs. https://github.com/mardemsean/smaf |
| Chicago (author-date) | Mardem, Sean. 2026. *SMard Agent Flow: From Discomfort to Production*. V. 0.9.0. SMard Labs. https://github.com/mardemsean/smaf. |
| IEEE | S. Mardem, *SMard Agent Flow: From Discomfort to Production*, version 0.9.0. SMard Labs, 2026. [Online]. Available: https://github.com/mardemsean/smaf |
| MLA 9 | Mardem, Sean. *SMard Agent Flow: From Discomfort to Production*. Version 0.9.0, SMard Labs, 2026, github.com/mardemsean/smaf. |

```bibtex
@software{mardem_smard_agent_flow_2026,
  author    = {Mardem, Sean},
  title     = {{SMard Agent Flow}: from discomfort to production},
  version   = {0.9.0},
  year      = {2026},
  month     = dec,
  publisher = {SMard Labs},
  address   = {Natal, Brazil},
  url       = {https://github.com/mardemsean/smaf},
  license   = {MIT}
}
```

## Author

<p align="center">
<a href="https://mardemsean.org"><img src="assets/author-card.png" width="760" alt="Project author: Sean Mardem. Computational Linguistics and Epistemology. Applied Engineer in Agentic Harness Construction. Founder of SMard Labs, CEO of Ominis-Watson LLM Projects, UFRN. Natal, RN, Brazil."></a>
</p>

<p align="center">
<a href="https://mardemsean.org">mardemsean.org</a> ·
<a href="mailto:smardlabs@mardemsean.org">smardlabs@mardemsean.org</a> ·
<a href="https://github.com/mardemsean">GitHub</a> ·
<a href="https://www.linkedin.com/in/sean-mardem-2643b9204/">LinkedIn</a> ·
<a href="https://orcid.org/0009-0004-5677-2402">ORCID</a> ·
<a href="https://scholar.google.com/citations?user=ZdGNDUsAAAAJ">Google Scholar</a> ·
<a href="https://huggingface.co/sean-mardem">Hugging Face</a> ·
<a href="https://www.youtube.com/@sean.mardem">YouTube</a>
</p>
