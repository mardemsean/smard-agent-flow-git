# Codex adapter

![Visual overview (21-trade-off): README](../../docs/assets/v2-plugin-codex-readme.png)

This adapter packages all thirteen canonical skills and their resources as a
native Codex plugin. The source remains `../smard-agent-flow`; no fork of the
method's policies is maintained. Python 3.10+ and a Codex CLI with `plugin`
commands are required. The build is platform independent; native CLI execution
has been checked on Windows. Other operating systems still need an installation
smoke test.

From the repository root:

```text
python plugin/codex/install.py --install
codex plugin list --json
python -m unittest discover -s plugin/codex -p test_*.py
```

Without `--install`, the script only builds the marketplace. `--output PATH`
selects its persistent location; the default is under `$CODEX_HOME/plugins/local`
or `~/.codex/plugins/local`. Keep this directory after installation: skill links
resolve to its packaged method and resources. Moving it requires rebuilding and
registering the new location. An identical build is idempotent; a different
existing directory is preserved and rejected, so select a fresh output path for
an update. The build receipt records original and generated file hashes. If the
marketplace name is already registered at another location, the native manager
refuses the change. Use the removal commands below before registering the new
location; the installer never silently replaces an existing registration.

Installation uses `codex plugin marketplace add`, `codex plugin add`, then checks
`codex plugin list --json` for installed/enabled. It does not directly edit TOML,
copy credentials, execute model calls, remove earlier standalone skills, or
activate hooks/MCP servers. The generated manifest exposes `./skills/` through
`.codex-plugin/plugin.json`; the marketplace uses `.agents/plugins/marketplace.json`.
Claude-only root variables are resolved at build time to this installation's
packaged method. No `user_config.method_repo` override is assumed in Codex.

Start a new Codex session to refresh skill discovery. Select the namespaced plugin
skill offered by the client (for example `smard-agent-flow:handoff-ledger`); a particular
slash-command UI is not assumed. Existing duplicate standalone skill copies are
left intact. Installation/enabling does not prove hot reload in an existing chat.

To remove registration and cache using the native manager:

```text
codex plugin remove smard-agent-flow@smard-agent-flow-local
codex plugin marketplace remove smard-agent-flow-local
```

The source marketplace remains available for reinstallation. Preserve any local
edits before explicitly removing it. This adapter does not implement precompact
hooks, automatic memory recovery, the Spec Kit bridge, or runtime subagent roles;
agent Markdown is carried as a skill resource only. These remain separate work.
