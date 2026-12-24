# How to Write a Plugin Spec (`specs-plugin`)

A plugin spec governs an installable extension bundle for AI agent harnesses (**Google Antigravity**, **OpenAI Codex**, **Kimi Code**, **Muse Code**, **Claude Code**) or modular host applications — contracting its manifest schema, skill/command surface, `SHA-256` integrity, self-containment, and non-destructive host boundaries.

## When to Use `specs-plugin`
- Packaging skills, rules, agents, hooks, or UI extensions as a single versioned unit (`.claude-plugin/plugin.json`, `.smaf/plugins.json`).
- Enforcing byte-parity across multi-harness installers (`install_harnesses.py`) and preventing unapproved host mutations.

## Authoring Steps
1. **Own the Plugin Manifest, Skills Tree, and Installer Checks:** Keep plugin assets 100% self-contained inside the repository without machine-specific paths.
2. **Declare Exposed Skills, Commands, and Agents in `Exposes`:** Ensure skill folder names match frontmatter `name:` fields verbatim.
3. **Mandate Integrity & Host Safety in `Must` / `Must not`:** Require UTF-8 without BOM, version synchronization across manifest/package/citation files, `SHA-256` checksum digest verification against trusted `.smaf/plugins.json` entries before mutating host state, and zero destructive edits to unrelated user plugins or credentials.

## Canonical `.sdd` Example

```text
Spec: SMAF Multi-Harness Plugin

Purpose:
  Deliver the thirteen literate SMard Agent Flow skills and packaged method reference consistently across supported AI agent harnesses.

Structure:
  ./smaf: Canonical plugin bundle (manifest, thirteen skills, agents, and `./smaf/method` mirror)
  ./harnesses: Multi-harness atomic staging, `SHA-256` digest verification, and safety adapters
  ./install_harnesses.py: Cross-platform installer and verifier entrypoint
  ./test_install_harnesses.py: Hermetic digest-rejection and rollback test suite
  ./test.ps1: Static manifest, frontmatter, encoding, and mirror-drift checks

Owns:
  ./smaf/.claude-plugin/plugin.json
  ./smaf/skills
  ./smaf/agents
  ./harnesses
  ./install_harnesses.py
  ./test_install_harnesses.py
  ./test.ps1
  @install_harnesses

Exposes:
  @install_harnesses
  thirteen `/smaf:<skill>` (or `/smard-agent-flow:<skill>`) workflow skills

Must:
  Keep every `SKILL.md` UTF-8 without BOM with `name` matching its parent folder.
  Keep version strings identical across `./smaf/.claude-plugin/plugin.json`, `/package.json`, and `/CITATION.cff`.
  Maintain byte-identical synchronization between repository root method docs and `./smaf/method/`.
  Require every file the installer will publish to have a trusted expected `SHA-256` checksum digest entry in `/.smaf/plugins.json` and verify every published file against that digest, failing closed before mutating any host file when any published file lacks a registry entry or has a missing or mismatched digest.
  Stage bundle writes in a temporary directory and publish atomically, rolling back completely if any mid-install write fails so the host retains its complete pre-installation state.
  Preserve pre-existing unrelated user plugins and harness credentials during installation.

Must not:
  Embed hardcoded workstation usernames or drive letters.
  Ship stray unverified binaries anywhere inside `./smaf/` or `./harnesses/`.

Done when:
  `./test.ps1` and `./test_install_harnesses.py` report `13/13` UTF-8 no-BOM skills matching folder names, matching version strings across `./smaf/.claude-plugin/plugin.json`, `/package.json`, and `/CITATION.cff` (failing verification whenever any version differs), `0` `./smaf/method/` drift, fail-closed rejection prior to any host mutation both when a bundled `SKILL.md` entry is omitted from `/.smaf/plugins.json` and when any bundle digest is modified, injected mid-install failure rollback leaving the complete pre-installation host state with zero partial bundle files, zero hardcoded personal paths or stray binaries, and preserved pre-existing user plugins/credentials across all target harnesses.
```

## Verification Checklist
- Manifest, skills, and packaged mirror synchronize cleanly; UTF-8 no-BOM and zero personal paths hold; host installation is atomic and non-destructive.
