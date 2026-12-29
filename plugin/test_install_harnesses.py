#!/usr/bin/env python3
"""Hermetic unittest suite for install_harnesses.py across Antigravity, Codex, Kimi, and Muse."""
from __future__ import annotations

import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import install_harnesses as ih


def _discover_canonical_source() -> Path | None:
    """Locate a canonical plugin/smard-agent-flow bundle if available (read-only)."""
    env_src = os.environ.get('SMARD_AGENT_FLOW_SOURCE', '').strip()
    candidates: list[Path] = []
    if env_src:
        candidates.append(Path(env_src))
    candidates.append(SCRIPT_DIR / ih.PLUGIN_NAME)
    candidates.append(Path.cwd() / 'plugin' / ih.PLUGIN_NAME)
    for cand in candidates:
        manifest = cand / '.claude-plugin' / 'plugin.json'
        t2 = cand / 'method' / ih.TEMPLATES_V2_REL
        router = cand / 'skills' / ih.METHOD_ROUTER_SKILL / 'SKILL.md'
        if manifest.is_file() and t2.is_dir() and router.is_file():
            return cand
    return None


def _create_synthetic_source(base_dir: Path, version: str = '0.8.0') -> tuple[Path, Path]:
    """Create a minimal complete canonical plugin tree + stub codex packager in *base_dir*."""
    plugin_root = base_dir / 'plugin'
    src = plugin_root / ih.PLUGIN_NAME
    (src / '.claude-plugin').mkdir(parents=True)
    (src / '.claude-plugin' / 'plugin.json').write_text(
        json.dumps(
            {
                'name': ih.PLUGIN_NAME,
                'displayName': 'SMard Agent Flow',
                'version': version,
                'description': 'Synthetic test bundle for multi-harness installation.',
                'author': {'name': 'SMard Labs'},
                'repository': 'https://example.invalid/smard-agent-flow',
                'license': 'MIT',
                'keywords': ['workflow', 'method'],
                'userConfig': {
                    'method_repo': {
                        'type': 'string',
                        'title': 'Method repository',
                        'sensitive': False,
                        'required': False,
                    }
                },
            },
            indent=2,
        ),
        encoding='utf-8',
    )

    method_dir = src / 'method'
    method_dir.mkdir(parents=True)
    for doc in ih.METHOD_CORE_DOCS:
        (method_dir / doc).write_text(f'# {doc}\n\nCanonical v{version}.\n', encoding='utf-8')
    t2_dir = method_dir / ih.TEMPLATES_V2_REL
    t2_dir.mkdir(parents=True)
    from harnesses.bundle_sync import CANONICAL_TEMPLATES_V2
    for idx, t_name in enumerate(CANONICAL_TEMPLATES_V2, 1):
        (t2_dir / t_name).write_text(
            f'# Template {idx:02d}\n\nVersion {version}.\n',
            encoding='utf-8',
        )
    (t2_dir / 'assets').mkdir()
    (t2_dir / 'assets' / 'schema.json').write_text('{"version": 2}\n', encoding='utf-8')

    agents_dir = src / 'agents'
    agents_dir.mkdir(parents=True)
    (agents_dir / 'SMard-Coordinate-Reviewer.md').write_text(
        '---\nname: SMard-Coordinate-Reviewer\ndescription: Read-only adversarial reviewer for :coordinate retake plans.\n---\n\nReviewer prompt.\n',
        encoding='utf-8',
    )

    for skill in ih.CANONICAL_SKILLS:
        sdir = src / 'skills' / skill
        sdir.mkdir(parents=True)
        (sdir / 'SKILL.md').write_text(
            f'---\nname: {skill}\ndescription: Test skill {skill}.\n---\n\n'
            f'# /smard-agent-flow:{skill}\n\n'
            'Precedence of the ROOT: `${user_config.method_repo}` if non-empty and existing; '
            'otherwise `${CLAUDE_PLUGIN_ROOT}/method`.\n\n'
            '1. `${CLAUDE_PLUGIN_ROOT}/skills/start-flow/SKILL.md`, section 1.\n',
            encoding='utf-8',
        )
        if skill == 'coordinate':
            (sdir / 'assets').mkdir()
            (sdir / 'assets' / 'tags.schema.json').write_text('{"type": "object"}\n', encoding='utf-8')
            (sdir / 'tests').mkdir()
            (sdir / 'tests' / 'note.md').write_text(
                'Check `${user_config.method_repo}` resolution.\n',
                encoding='utf-8',
            )

    codex_dir = plugin_root / 'codex'
    codex_dir.mkdir(parents=True)
    codex_script = codex_dir / 'install.py'
    codex_script.write_text(
        '#!/usr/bin/env python3\n'
        'import argparse, json, shutil\n'
        'from pathlib import Path\n'
        'SRC = Path(__file__).resolve().parents[1] / "smard-agent-flow"\n'
        'p = argparse.ArgumentParser()\n'
        'p.add_argument("--output", required=True)\n'
        'p.add_argument("--install", action="store_true")\n'
        'a = p.parse_args()\n'
        'out = Path(a.output)\n'
        'manifest = json.loads((SRC / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))\n'
        'skills = sorted(d.name for d in (SRC / "skills").iterdir() if d.is_dir())\n'
        '(out / ".agents" / "plugins").mkdir(parents=True, exist_ok=True)\n'
        '(out / ".agents" / "plugins" / "marketplace.json").write_text(\n'
        '    json.dumps({"name": "smard-agent-flow-local", "plugins": [{"name": "smard-agent-flow", "source": {"source": "local", "path": "./plugins/smard-agent-flow"}}]}, indent=2), encoding="utf-8"\n'
        ')\n'
        'pl = out / "plugins" / "smard-agent-flow"\n'
        'if pl.exists(): shutil.rmtree(pl)\n'
        '(pl / ".codex-plugin").mkdir(parents=True, exist_ok=True)\n'
        '(pl / ".codex-plugin" / "plugin.json").write_text(\n'
        '    json.dumps({"name": "smard-agent-flow", "version": manifest["version"] + "-codex.3"}, indent=2), encoding="utf-8"\n'
        ')\n'
        'shutil.copytree(SRC / "method", pl / "method")\n'
        'shutil.copytree(SRC / "skills", pl / "skills")\n'
        'receipt = {"marketplace": "smard-agent-flow-local", "upstream_version": manifest["version"], "skills": skills}\n'
        '(out / "build-receipt.json").write_text(json.dumps(receipt, indent=2), encoding="utf-8")\n'
        'print(json.dumps(receipt))\n',
        encoding='utf-8',
    )
    return src, codex_script


class MultiHarnessInstallTest(unittest.TestCase):
    """End-to-end hermetic tests for all four harnesses in temporary directories."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix='saf_multi_harness_')
        self.root = Path(self._tmp.name)
        real_src = _discover_canonical_source()
        if real_src is not None:
            self.source_dir = real_src
            self.codex_installer = real_src.parent / 'codex' / 'install.py'
            self.using_real_source = True
        else:
            self.source_dir, self.codex_installer = _create_synthetic_source(self.root / 'src_repo')
            self.using_real_source = False

        self.agy_root = self.root / 'agy' / 'plugins' / ih.PLUGIN_NAME
        self.codex_home = self.root / 'codex_home'
        self.kimi_home = self.root / 'kimi_home'
        self.muse_dir = self.root / 'muse_cfg'
        self.claude_dir = self.root / 'claude_cfg'

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _cli_base_args(self) -> list[str]:
        return [
            '--source', str(self.source_dir),
            '--codex-installer', str(self.codex_installer),
            '--antigravity-root', str(self.agy_root),
            '--codex-home', str(self.codex_home),
            '--kimi-home', str(self.kimi_home),
            '--muse-config-dir', str(self.muse_dir),
            '--claude-config-dir', str(self.claude_dir),
        ]

    def _run_main_json(self, extra_args: list[str]) -> tuple[int, dict]:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = ih.main([*self._cli_base_args(), '--json', *extra_args])
        return rc, json.loads(buf.getvalue())

    def _seed_preexisting_state(self) -> None:
        # Antigravity: pre-existing user fields in plugin.json + unrelated sibling skill + extra dir
        (self.agy_root / 'skills' / 'smard-ledger-handoff').mkdir(parents=True)
        (self.agy_root / 'skills' / 'smard-ledger-handoff' / 'SKILL.md').write_text(
            '---\nname: smard-ledger-handoff\n---\nKeep me untouched.\n',
            encoding='utf-8',
        )
        (self.agy_root / 'plugin.json').write_text(
            json.dumps(
                {
                    'name': ih.PLUGIN_NAME,
                    'version': '0.6.0',
                    'disabled': False,
                    'suggestedPrompts': ['Keep this custom prompt'],
                },
                indent=2,
            ),
            encoding='utf-8',
        )

        # Codex: unrelated sibling skill
        (self.codex_home / 'skills' / 'custom-codex-skill').mkdir(parents=True)
        (self.codex_home / 'skills' / 'custom-codex-skill' / 'SKILL.md').write_text(
            'Unrelated Codex skill.\n',
            encoding='utf-8',
        )

        # Kimi: unrelated sibling skill + legacy clarify skill pointing at .gemini
        (self.kimi_home / 'skills' / 'custom-kimi-skill').mkdir(parents=True)
        (self.kimi_home / 'skills' / 'custom-kimi-skill' / 'SKILL.md').write_text(
            'Unrelated Kimi skill.\n',
            encoding='utf-8',
        )
        (self.kimi_home / 'skills' / 'clarify').mkdir(parents=True)
        (self.kimi_home / 'skills' / 'clarify' / 'SKILL.md').write_text(
            '---\nname: clarify\ndescription: Legacy v0.7.0 clarify skill\n---\n'
            '# /smard-agent-flow:clarify\n'
            'Precedence of the ROOT: ~/.gemini/config/plugins/smard-agent-flow/method\n',
            encoding='utf-8',
        )
        # Third-party legacy-named skill mentioning smard-agent-flow MUST NOT be deleted
        (self.kimi_home / 'skills' / 'analyze').mkdir(parents=True)
        (self.kimi_home / 'skills' / 'analyze' / 'SKILL.md').write_text(
            '---\nname: analyze\ndescription: Third-party analyzer\n---\n'
            '# Third-Party Analyzer\n'
            'Compatible with mardemsean/smard-agent-flow-git workflows.\n',
            encoding='utf-8',
        )

        # Muse: rich existing settings.json + stale agents/ dir inside bundle
        self.muse_dir.mkdir(parents=True)
        (self.muse_dir / 'settings.json').write_text(
            json.dumps(
                {
                    'schema_version': 1,
                    'provider': 'custom-provider',
                    'tui': {'theme': 'solarized-dark'},
                    'mcpServers': {'local-tool': {'command': 'tool-bin'}},
                    'skills': {
                        'activation': {
                            'plugin': {
                                'plugin:other-plugin:helper': 'on',
                                'plugin:smard-agent-flow:clarify': 'off',
                            }
                        }
                    },
                },
                indent=2,
            ),
            encoding='utf-8',
        )
        stale_agents = self.muse_dir / 'plugins' / ih.PLUGIN_NAME / 'agents'
        stale_agents.mkdir(parents=True)
        (stale_agents / 'legacy-agent.md').write_text('stale\n', encoding='utf-8')

        # Claude foreign-import pre-existing older copy
        claude_plugin = self.claude_dir / 'skills' / ih.PLUGIN_NAME
        (claude_plugin / '.claude-plugin').mkdir(parents=True)
        (claude_plugin / '.claude-plugin' / 'plugin.json').write_text(
            json.dumps({'name': ih.PLUGIN_NAME, 'version': '0.6.2'}, indent=2),
            encoding='utf-8',
        )

    def test_01_dry_run_makes_zero_mutations(self) -> None:
        self._seed_preexisting_state()
        before_settings = (self.muse_dir / 'settings.json').read_bytes()
        before_kimi_clarify = (self.kimi_home / 'skills' / 'clarify' / 'SKILL.md').read_bytes()

        rc, report = self._run_main_json(['--harnesses', 'all', '--dry-run'])
        self.assertEqual(rc, 0)
        self.assertTrue(report['ok'])
        self.assertEqual(report['mode'], 'dry-run')
        self.assertEqual(report['verify'], {})
        self.assertEqual(set(report['install']), set(ih.ALL_HARNESSES))

        # Nothing on disk was created or modified
        self.assertEqual((self.muse_dir / 'settings.json').read_bytes(), before_settings)
        self.assertEqual((self.kimi_home / 'skills' / 'clarify' / 'SKILL.md').read_bytes(), before_kimi_clarify)
        self.assertFalse((self.agy_root / 'method').exists())
        self.assertFalse((self.codex_home / 'plugins').exists())
        self.assertFalse((self.kimi_home / 'plugins').exists())
        self.assertFalse((self.muse_dir / 'plugins' / ih.PLUGIN_NAME / 'method').exists())

    def test_02_full_install_verify_and_idempotent_upgrade(self) -> None:
        self._seed_preexisting_state()

        # 1) Full install + automatic verification across all 4 harnesses
        rc, report = self._run_main_json(['--harnesses', 'all'])
        self.assertEqual(rc, 0, msg=json.dumps(report, indent=2))
        self.assertTrue(report['ok'])
        expected_version = report['version']

        for target in ih.ALL_HARNESSES:
            v = report['verify'][target]
            self.assertTrue(v['ok'], msg=f'{target} verify failed: {json.dumps(v, indent=2)}')
            self.assertEqual(v['version'], expected_version)
            self.assertEqual(v['skills_verified'], 13)
            self.assertEqual(v['templates_v2_verified'], 25)

        # Verify 0 unresolved placeholders across all installed skill Markdown files in all 4 harnesses
        skill_roots = [
            self.agy_root / 'skills',
            self.codex_home / 'skills',
            self.kimi_home / 'skills',
            self.muse_dir / 'plugins' / ih.PLUGIN_NAME / 'skills',
        ]
        for sroot in skill_roots:
            for md in sroot.rglob('*.md'):
                txt = md.read_text(encoding='utf-8')
                for marker in ih.UNRESOLVED_PLACEHOLDERS:
                    self.assertNotIn(marker, txt, msg=f'Unresolved {marker} in {md}')

        # Verify Antigravity preserved sibling skill + user plugin.json fields + created method alias + hooks.json
        self.assertTrue((self.agy_root / 'skills' / 'smard-ledger-handoff' / 'SKILL.md').is_file())
        agy_manifest = json.loads((self.agy_root / 'plugin.json').read_text(encoding='utf-8'))
        self.assertEqual(agy_manifest['version'], expected_version)
        self.assertEqual(agy_manifest['suggestedPrompts'], ['Keep this custom prompt'])
        agy_hooks = json.loads((self.agy_root / 'hooks.json').read_text(encoding='utf-8'))
        self.assertIn('smard-agent-flow-audit-custody', agy_hooks)
        auditor_agy = self.agy_root / 'agents' / 'SMard-Documentary-Custody-Auditor.md'
        if auditor_agy.is_file():
            aud_txt = auditor_agy.read_text(encoding='utf-8')
            self.assertIn('  - write_file\n', aud_txt)
            self.assertNotIn('  - edit_file\n', aud_txt)
        agy_method_alias = (self.agy_root / 'skills' / 'method' / 'SKILL.md').read_text(encoding='utf-8')
        self.assertIn('\nname: method\n', agy_method_alias.replace('\r\n', '\n'))

        # Verify Codex preserved sibling skill + marketplace + runtime backing
        self.assertTrue((self.codex_home / 'skills' / 'custom-codex-skill' / 'SKILL.md').is_file())
        self.assertTrue((self.codex_home / 'plugins' / 'smard-agent-flow-marketplace' / 'build-receipt.json').is_file())
        self.assertTrue((self.codex_home / 'plugins' / 'smard-agent-flow-runtime' / 'method' / 'AGENTS.md').is_file())

        # Verify Kimi eliminated .gemini paths, pruned stale files, preserved sibling skill, created method alias
        self.assertTrue((self.kimi_home / 'skills' / 'custom-kimi-skill' / 'SKILL.md').is_file())
        self.assertFalse((self.kimi_home / 'skills' / 'clarify').exists())
        self.assertTrue((self.kimi_home / 'skills' / 'analyze' / 'SKILL.md').is_file())
        kimi_explore = (self.kimi_home / 'skills' / 'explore' / 'SKILL.md').read_text(encoding='utf-8')
        self.assertNotIn('.gemini', kimi_explore)
        self.assertIn((self.kimi_home / 'plugins' / ih.PLUGIN_NAME / 'method').as_posix(), kimi_explore)
        kimi_method_alias = (self.kimi_home / 'skills' / 'method' / 'SKILL.md').read_text(encoding='utf-8')
        self.assertIn('\nname: method\n', kimi_method_alias.replace('\r\n', '\n'))

        # Verify Muse preserved settings.json keys, activated all 12 skills, pruned stale agents/, refreshed Claude copy
        muse_settings = json.loads((self.muse_dir / 'settings.json').read_text(encoding='utf-8'))
        self.assertEqual(muse_settings['provider'], 'custom-provider')
        self.assertEqual(muse_settings['tui']['theme'], 'solarized-dark')
        self.assertEqual(muse_settings['mcpServers']['local-tool']['command'], 'tool-bin')
        plugin_act = muse_settings['skills']['activation']['plugin']
        self.assertEqual(plugin_act['plugin:other-plugin:helper'], 'on')
        for skill in ih.CANONICAL_SKILLS:
            self.assertEqual(plugin_act[f'plugin:{ih.PLUGIN_NAME}:{skill}'], 'on')
        self.assertFalse((self.muse_dir / 'plugins' / ih.PLUGIN_NAME / 'agents').exists())
        muse_manifest = json.loads(
            (self.muse_dir / 'plugins' / ih.PLUGIN_NAME / '.claude-plugin' / 'plugin.json').read_text(encoding='utf-8')
        )
        self.assertEqual(set(muse_manifest), set(ih.MUSE_SUPPORTED_MANIFEST_FIELDS))

        if report['verify']['muse']['muse_validate']['ran']:
            self.assertTrue(report['verify']['muse']['muse_validate']['valid'])
            self.assertEqual(report['verify']['muse']['muse_validate']['error_count'], 0)
            self.assertEqual(report['verify']['muse']['muse_validate']['diagnostics_count'], 0)
            self.assertEqual(report['verify']['muse']['muse_validate']['compatibility'], 'full')

        claude_manifest = json.loads(
            (self.claude_dir / 'skills' / ih.PLUGIN_NAME / '.claude-plugin' / 'plugin.json').read_text(encoding='utf-8')
        )
        self.assertEqual(claude_manifest['version'], expected_version)

        # 2) Standalone --verify-only succeeds cleanly
        rc_v, report_v = self._run_main_json(['--harnesses', 'all', '--verify-only'])
        self.assertEqual(rc_v, 0)
        self.assertTrue(report_v['ok'])
        self.assertEqual(report_v['install'], {})

        # 3) Idempotent second run writes zero files across Antigravity, Kimi, and Muse
        rc_2, report_2 = self._run_main_json(['--harnesses', 'antigravity,kimi,muse'])
        self.assertEqual(rc_2, 0)
        self.assertTrue(report_2['ok'])
        for target in ('antigravity', 'kimi', 'muse'):
            inst = report_2['install'][target]
            self.assertFalse(inst['manifest_changed'], msg=f'{target} manifest changed on idempotent rerun')
            self.assertEqual(inst['method']['written'], 0)
            self.assertEqual(inst['method']['removed'], 0)
            for sname, sstat in inst['skills'].items():
                self.assertEqual(sstat['written'], 0, msg=f'{target}:{sname} wrote files on idempotent rerun')
                self.assertEqual(sstat['removed'], 0)
        self.assertFalse(report_2['install']['muse']['settings']['changed'])

    def test_03_verify_detects_tampering_and_unresolved_placeholders(self) -> None:
        rc, _ = self._run_main_json(['--harnesses', 'antigravity,kimi,muse'])
        self.assertEqual(rc, 0)

        # Tamper one templates-v2 file in Antigravity -> SHA-256 verification must fail
        t2_dir = self.agy_root / 'method' / ih.TEMPLATES_V2_REL
        first_tpl = sorted(p for p in t2_dir.iterdir() if p.is_file() and p.suffix.lower() == '.md')[0]
        first_tpl.write_text('tampered template content\n', encoding='utf-8')
        rc_bad_tpl, rep_bad_tpl = self._run_main_json(['--harnesses', 'antigravity', '--verify-only'])
        self.assertEqual(rc_bad_tpl, 1)
        self.assertFalse(rep_bad_tpl['verify']['antigravity']['ok'])
        self.assertEqual(rep_bad_tpl['verify']['antigravity']['templates_v2_verified'], 24)

        # Inject unresolved placeholder into Kimi skill -> verification must fail
        kimi_clarify = self.kimi_home / 'skills' / 'explore' / 'SKILL.md'
        kimi_clarify.write_text(
            kimi_clarify.read_text(encoding='utf-8') + '\n${CLAUDE_PLUGIN_ROOT}/method\n',
            encoding='utf-8',
        )
        rc_bad_kimi, rep_bad_kimi = self._run_main_json(['--harnesses', 'kimi', '--verify-only'])
        self.assertEqual(rc_bad_kimi, 1)
        self.assertFalse(rep_bad_kimi['verify']['kimi']['ok'])

        # Disable one Muse skill activation -> verification must fail
        settings_path = self.muse_dir / 'settings.json'
        settings = json.loads(settings_path.read_text(encoding='utf-8'))
        settings['skills']['activation']['plugin'][f'plugin:{ih.PLUGIN_NAME}:contract-sign'] = 'off'
        settings_path.write_text(json.dumps(settings, indent=2), encoding='utf-8')
        rc_bad_muse, rep_bad_muse = self._run_main_json(['--harnesses', 'muse', '--verify-only'])
        self.assertEqual(rc_bad_muse, 1)
        self.assertFalse(rep_bad_muse['verify']['muse']['settings_ok'])

    def test_04_mocked_codex_and_muse_cli_branches(self) -> None:
        syn_src, syn_codex = _create_synthetic_source(self.root / 'syn_cli_repo')
        paths = ih.resolve_harness_paths(
            antigravity_root=self.root / 'm_agy',
            codex_home=self.root / 'm_codex',
            kimi_home=self.root / 'm_kimi',
            muse_config_dir=self.root / 'm_muse',
            claude_config_dir=self.root / 'm_claude',
        )

        # Case A: offline mode (no codex or muse binary on PATH)
        offline_deps = ih.RuntimeDeps(which=lambda _name: None, run_cmd=subprocess.run)
        rep_off = ih.run_harnesses(
            source_dir=syn_src,
            harnesses=('codex', 'muse'),
            paths=paths,
            codex_installer=syn_codex,
            deps=offline_deps,
        )
        self.assertTrue(rep_off['ok'])
        self.assertEqual(rep_off['install']['codex']['cli_mode'], 'offline-packaged')
        self.assertEqual(rep_off['install']['muse']['cli']['cli_mode'], 'offline-packaged')

        # Case B: online mode with mocked codex + muse CLIs (testing full command sequence)
        mock_bin_dir = self.root / 'mock_bin'
        mock_bin_dir.mkdir(parents=True, exist_ok=True)
        fake_muse_bin = mock_bin_dir / ('muse.exe' if os.name == 'nt' else 'muse')
        fake_codex_bin = mock_bin_dir / ('codex.exe' if os.name == 'nt' else 'codex')
        fake_muse_bin.write_bytes(b'mock-muse')
        fake_codex_bin.write_bytes(b'mock-codex')
        recorded_cmds: list[list[str]] = []

        def fake_run(cmd, **kwargs):
            recorded_cmds.append(list(cmd))
            if Path(cmd[0]) == fake_muse_bin:
                sub = cmd[1:3]
                if sub == ['plugins', 'validate']:
                    payload = {
                        'valid': True,
                        'diagnostics': [],
                        'plugin': {'compatibility': {'summary': 'full'}},
                    }
                    return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(payload), stderr='')
                return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({'ok': True}), stderr='')
            # Real synthetic codex packager runs cleanly with --install accepted
            return subprocess.run(cmd, **kwargs)

        online_deps = ih.RuntimeDeps(
            which=lambda name: str(fake_muse_bin) if name == 'muse' else (str(fake_codex_bin) if name == 'codex' else None),
            run_cmd=fake_run,
        )
        rep_on = ih.run_harnesses(
            source_dir=syn_src,
            harnesses=('codex', 'muse'),
            paths=paths,
            codex_installer=syn_codex,
            deps=online_deps,
            allow_cli_on_custom_root=True,
        )
        self.assertTrue(rep_on['ok'])
        self.assertEqual(rep_on['install']['codex']['cli_mode'], 'online-installed')
        self.assertIn('--install', rep_on['install']['codex']['packager_command'])
        self.assertEqual(rep_on['install']['muse']['cli']['cli_mode'], 'user-scope-installed')

        muse_subcommands = [c[1:3] for c in recorded_cmds if Path(c[0]) == fake_muse_bin]
        self.assertEqual(
            muse_subcommands[:3],
            [['plugins', 'validate'], ['plugins', 'install'], ['plugins', 'enable']],
        )

    def test_05_symlink_and_unrelated_dir_security_rejection(self) -> None:
        # Unrelated directory at claude_dir/skills/smard-agent-flow must be rejected
        foreign_dir = self.claude_dir / 'skills' / ih.PLUGIN_NAME
        foreign_dir.mkdir(parents=True)
        (foreign_dir / '.claude-plugin').mkdir()
        (foreign_dir / '.claude-plugin' / 'plugin.json').write_text(
            json.dumps({'name': 'some-other-plugin', 'version': '1.0.0'}),
            encoding='utf-8',
        )
        rc_foreign, rep_foreign = self._run_main_json(['--harnesses', 'muse'])
        self.assertEqual(rc_foreign, 1)
        self.assertFalse(rep_foreign['ok'])

        # Symlink or Windows directory junction at target root must be rejected
        real_target = self.root / 'real_target_dir'
        real_target.mkdir()
        link_path = self.root / 'link_target_dir'
        created_link = False
        try:
            os.symlink(real_target, link_path, target_is_directory=True)
            created_link = True
        except OSError:
            if os.name == 'nt':
                res = subprocess.run(
                    ['cmd.exe', '/d', '/c', 'mklink', '/J', str(link_path), str(real_target)],
                    capture_output=True,
                    text=True,
                )
                created_link = (res.returncode == 0 and link_path.exists())
        if created_link:
            self.assertTrue(ih.is_reparse_or_symlink(link_path))
            with self.assertRaises(ih.SecurityError):
                ih.assert_safe_path(link_path / 'sub')
            # safe_remove_entry must reject symlink/junction ancestor and cleanly remove directory junctions
            victim_file = real_target / 'keep_me.md'
            victim_file.write_text('do not delete', encoding='utf-8')
            with self.assertRaises(ih.SecurityError):
                ih.safe_remove_entry(link_path / 'keep_me.md')
            self.assertTrue(victim_file.is_file())
            ih.safe_remove_entry(link_path, trusted_root=self.root)
            self.assertFalse(link_path.exists())
            self.assertTrue(victim_file.is_file())

        # Non-finite JSON floats and out-of-root bundle sync paths must be rejected
        with self.assertRaises(ValueError):
            ih.atomic_write_json(self.root / 'nan.json', {'bad': float('nan')})
        with self.assertRaises(ih.SecurityError):
            ih.sync_owned_tree(self.root / 'owned_sub', {'../escape.md': b'bad'}, dry_run=False)

    def test_06_public_repo_sanitization_no_personal_paths(self) -> None:
        import re
        win_home_re = re.compile(r'(?i)[A-Z]:[/\\]Users[/\\]')
        for fname in ('install_harnesses.py', 'test_install_harnesses.py', 'harnesses/fs_safety.py', 'harnesses/agent_frontmatter.py', 'harnesses/bundle_sync.py', 'harnesses/adapters_agy_codex.py', 'harnesses/adapter_kimi.py', 'harnesses/adapter_muse.py'):
            txt = (SCRIPT_DIR / fname).read_text(encoding='utf-8')
            self.assertIsNone(win_home_re.search(txt), msg=f'Hardcoded user path found in {fname}')

    def test_07_agent_frontmatter_translation_per_harness(self) -> None:
        from harnesses.agent_frontmatter import translate_agent_markdown

        sample = (
            b'---\n'
            b'name: sample-auditor\n'
            b'description: Read-only audit witness for test verification.\n'
            b'model: inherit\n'
            b'color: cyan\n'
            b'tools: ["Read", "Grep", "Glob", "Bash", "Write", "WebSearch", "mcp__remote-devices__device_list_dir"]\n'
            b'---\n\n'
            b'Body stays byte-identical.\n'
        )
        self.assertEqual(translate_agent_markdown(sample, harness='claude'), sample)

        agy = translate_agent_markdown(sample, harness='antigravity').decode('utf-8')
        self.assertIn('mainAgent: true\n', agy)
        self.assertIn('subagent: true\n', agy)
        self.assertIn('commandExecutionPolicy: auto\n', agy)
        self.assertIn('  - read_file\n  - run_command\n  - manage_task\n  - write_file\n  - search_web\n  - send_message\n', agy)
        self.assertNotIn('edit_file', agy)
        self.assertNotIn('mcp__remote-devices__', agy)
        self.assertNotIn('color:', agy)
        self.assertTrue(agy.endswith('Body stays byte-identical.\n'))

        codex = translate_agent_markdown(sample, harness='codex').decode('utf-8')
        self.assertIn('tools: ["read", "search", "shell", "write", "web_search"]', codex)
        self.assertNotIn('mcp__remote-devices__', codex)

        kimi = translate_agent_markdown(sample, harness='kimi').decode('utf-8')
        self.assertIn('tools: ["ReadFile", "Grep", "Glob", "Shell", "WriteFile", "SearchWeb"]', kimi)
        self.assertNotIn('StrReplaceFile', kimi)

        with self.assertRaises(ValueError):
            translate_agent_markdown(sample, harness='unknown-harness')


if __name__ == '__main__':
    unittest.main(verbosity=2)
