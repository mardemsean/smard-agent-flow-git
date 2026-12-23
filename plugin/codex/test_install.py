import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('adapter', Path(__file__).with_name('install.py'))
adapter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adapter)


class InstallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ext_base = adapter._select_external_temp_base(adapter.SOURCE)
        cls._shared_temp = tempfile.TemporaryDirectory(dir=str(ext_base))
        cls.addClassCleanup(cls._shared_temp.cleanup)
        cls._shared_ready_dir = Path(cls._shared_temp.name) / 'ready marketplace with spaces'
        adapter.build(adapter.SOURCE, cls._shared_ready_dir)

    def setUp(self):
        ext_base = adapter._select_external_temp_base(adapter.SOURCE)
        self.temp = tempfile.TemporaryDirectory(dir=str(ext_base))
        self.addCleanup(self.temp.cleanup)
        self.output = Path(self.temp.name) / 'marketplace with spaces'
        self.ready_dir = self._shared_ready_dir

    def test_all_skills_and_resources_are_carried(self):
        receipt = adapter.build(adapter.SOURCE, self.output)
        self.assertEqual(len(receipt['skills']), 13)
        root = self.output / 'plugins/smard-agent-flow'
        tracked_set = adapter._discover_git_tracked_source_relpaths(adapter.SOURCE)
        expected_skill_dirs = sorted(
            {
                rel.parts[1]
                for rel in adapter._collect_packaged_source_relpaths(adapter.SOURCE, tracked_set)
                if len(rel.parts) >= 3 and rel.parts[0] == 'skills' and rel.name == 'SKILL.md'
            }
        )
        actual_skill_dirs = sorted(p.name for p in (root / 'skills').iterdir() if p.is_dir())
        self.assertEqual(actual_skill_dirs, expected_skill_dirs)
        self.assertTrue((root / 'skills/coordinate/assets/situation.schema.json').is_file())
        self.assertTrue((root / 'skills/rewrite-clear/reference/ste-rules.md').is_file())
        for rel in adapter._collect_packaged_source_relpaths(adapter.SOURCE, tracked_set):
            if rel.parts[0] != 'skills':
                continue
            src_file = adapter.SOURCE / rel
            packaged = root / rel
            self.assertTrue(packaged.is_file(), f'Missing packaged skill file: {rel}')
            if src_file.name != 'SKILL.md':
                self.assertEqual(packaged.read_bytes(), src_file.read_bytes(), f'Skill resource drifted: {rel}')
        self.assertEqual((root / 'method/RULES.md').read_bytes(), (adapter.SOURCE / 'method/RULES.md').read_bytes())

    def test_pycache_named_temp_ancestor_does_not_drop_packaged_files(self):
        pycache_tmp = Path(self.temp.name) / '__pycache__'
        pycache_tmp.mkdir()
        orig_select = adapter._select_external_temp_base
        adapter._select_external_temp_base = lambda _: pycache_tmp
        try:
            receipt = adapter.build(adapter.SOURCE, self.output)
            self.assertEqual(len(receipt['skills']), 13)
            self.assertTrue((self.output / 'plugins/smard-agent-flow/skills/handoff-ledger/SKILL.md').is_file())
        finally:
            adapter._select_external_temp_base = orig_select

    def test_expected_version_mismatch_is_rejected(self):
        with self.assertRaises(ValueError):
            adapter.build(adapter.SOURCE, self.output, expected_version='0.0.0-mismatch')

    def test_native_manifest_and_resolved_paths(self):
        adapter.build(adapter.SOURCE, self.output)
        root = self.output / 'plugins/smard-agent-flow'
        native = json.loads((root / '.codex-plugin/plugin.json').read_text(encoding='utf-8'))
        self.assertEqual(native['skills'], './skills/')
        self.assertNotIn('hooks', native)
        for skill in (root / 'skills').glob('*/SKILL.md'):
            text = skill.read_text(encoding='utf-8')
            self.assertNotIn('${CLAUDE_PLUGIN_ROOT}', text)
            self.assertNotIn('${user_config.', text)
            self.assertNotIn('$ARGUMENTS', text)
        self.assertIn(root.resolve().as_posix() + '/method', (root / 'skills/handoff-ledger/SKILL.md').read_text(encoding='utf-8'))

    def test_repeated_build_is_idempotent_and_canonical_order_preserved(self):
        first = adapter.build(adapter.SOURCE, self.output)
        second = adapter.build(adapter.SOURCE, self.output)
        self.assertEqual(first, second)
        self.assertEqual(list(first['source_sha256'].keys()), list(second['source_sha256'].keys()))
        self.assertEqual(list(first['output_sha256'].keys()), list(second['output_sha256'].keys()))
        keys = list(first['source_sha256'].keys())
        tracked_set = adapter._discover_git_tracked_source_relpaths(adapter.SOURCE)
        expected_all = [r.as_posix() for r in adapter._collect_packaged_source_relpaths(adapter.SOURCE, tracked_set)]
        for folder in ('skills', 'method'):
            expected_folder = [k for k in expected_all if k.startswith(folder + '/')]
            folder_keys = [k for k in keys if k.startswith(folder + '/')]
            self.assertEqual(folder_keys, expected_folder)

    def test_existing_different_destination_is_not_overwritten(self):
        self.output.mkdir()
        marker = self.output / 'keep.txt'
        marker.write_text('operator data', encoding='utf-8')
        with self.assertRaises(ValueError):
            adapter.build(adapter.SOURCE, self.output)
        self.assertEqual(marker.read_text(encoding='utf-8'), 'operator data')

    def test_existing_empty_destination_is_not_overwritten(self):
        self.output.mkdir()
        with self.assertRaises(ValueError):
            adapter.build(adapter.SOURCE, self.output)

    def test_source_overlap_and_unc_output_rejected(self):
        with self.assertRaises(ValueError):
            adapter.payload(adapter.SOURCE, adapter.SOURCE / 'generated')
        repo_wf_overlap = adapter.SOURCE.parent.parent / 'docs' / 'production-workflow' / 'nested-out'
        with self.assertRaises(ValueError):
            adapter.payload(adapter.SOURCE, repo_wf_overlap)
        if os.name == 'nt':
            verbatim_overlap = '\\\\?\\' + str(adapter.SOURCE.resolve() / 'generated')
            with self.assertRaises(ValueError):
                adapter.payload(adapter.SOURCE, verbatim_overlap)
            with self.assertRaises(ValueError):
                adapter.build(adapter.SOURCE, '\\\\server\\share\\out')
            with self.assertRaises(ValueError):
                adapter.build(adapter.SOURCE, '\\\\?\\C:drive-relative-out')

    def test_strict_json_rejects_duplicate_keys_and_nonfinite_numbers(self):
        with self.assertRaises(ValueError):
            adapter._strict_json_loads('{"name": "a", "name": "b"}')
        with self.assertRaises(ValueError):
            adapter._strict_json_loads('{"x": NaN}')
        with self.assertRaises(ValueError):
            adapter._strict_json_loads('{"x": 1e400}')

    def test_mixed_unc_detection_and_minimal_env_never_sets_empty_path(self):
        if os.name == 'nt':
            self.assertTrue(adapter._is_win_unc_or_device_path('\\\\server\\share'))
            self.assertTrue(adapter._is_win_unc_or_device_path('//server/share'))
            self.assertTrue(adapter._is_win_unc_or_device_path('\\/server\\share'))
            self.assertTrue(adapter._is_win_unc_or_device_path('/\\server/share'))
            self.assertFalse(adapter._is_win_unc_or_device_path('\\\\?\\C:\\Tools\\codex.exe'))
            self.assertEqual(
                adapter._split_env_path_entries(r'"C:\Tools;Archive\bin";C:\Other'),
                [r'C:\Tools;Archive\bin', r'C:\Other'],
            )
        with self.assertRaises(ValueError):
            adapter.install(self.ready_dir, lambda argv, **kw: subprocess.CompletedProcess(argv, 0, '{}', ''), codex=[])
        with self.assertRaises(ValueError):
            adapter.install(
                self.ready_dir,
                lambda argv, **kw: subprocess.CompletedProcess(argv, 0, '{}', ''),
                codex=['cmd.exe', '/c', 'codex.cmd'],
            )
        prev_key = os.environ.get('OPENAI_API_KEY')
        prev_path = os.environ.get('PATH')
        os.environ['OPENAI_API_KEY'] = 'sk-test-secret-do-not-leak'
        os.environ['PATH'] = '.'
        try:
            clean_env = adapter._build_minimal_codex_env(adapter.SOURCE)
            self.assertNotIn('OPENAI_API_KEY', clean_env)
            self.assertTrue(bool(clean_env.get('PATH', '').strip()))
            self.assertNotIn('.', clean_env['PATH'].split(os.pathsep))
            self.assertNotIn('', clean_env['PATH'].split(os.pathsep))
        finally:
            if prev_key is None:
                os.environ.pop('OPENAI_API_KEY', None)
            else:
                os.environ['OPENAI_API_KEY'] = prev_key
            if prev_path is None:
                os.environ.pop('PATH', None)
            else:
                os.environ['PATH'] = prev_path

    def test_separate_git_dir_discovers_linked_worktrees_and_ignores_unc_gitdir(self):
        base = Path(self.temp.name) / 'sep-git-test'
        main_wt = base / 'main-wt'
        sep_git = base / 'separate.git'
        linked_wt = base / 'linked-wt'
        fake_source = main_wt / 'plugin' / 'smard-agent-flow'
        fake_source.mkdir(parents=True)
        linked_wt.mkdir(parents=True)
        (sep_git / 'worktrees' / 'linked').mkdir(parents=True)
        (sep_git / 'worktrees' / 'unc-evil').mkdir(parents=True)
        (main_wt / '.git').write_text(f'gitdir: {sep_git}\n', encoding='utf-8')
        (sep_git / 'worktrees' / 'linked' / 'gitdir').write_text(str(linked_wt / '.git') + '\n', encoding='utf-8')
        (sep_git / 'worktrees' / 'unc-evil' / 'gitdir').write_text('\\\\evil-host\\share\\.git\n', encoding='utf-8')
        forbidden = adapter._discover_forbidden_worktrees(fake_source)
        norm = {adapter._norm_key(p) for p in forbidden}
        self.assertIn(adapter._norm_key(linked_wt.resolve(strict=False)), norm)
        # Ensure parent directory of separate.git (`base`) is NOT added as a forbidden subtree
        self.assertNotIn(adapter._norm_key(base.resolve(strict=False)), norm)
        self.assertFalse(
            any(
                adapter._is_win_unc_or_device_path(str(p))
                or str(p).replace('/', '\\').lower().startswith('\\\\evil-host\\')
                for p in forbidden
            )
        )

        # Nested empty .git inside a subdirectory must not conceal enclosing parent checkout
        enclosing = base / 'enclosing-repo'
        nested_sub = enclosing / 'sub' / 'plugin' / 'smard-agent-flow'
        nested_sub.mkdir(parents=True)
        (enclosing / '.git').mkdir()
        (enclosing / 'sub' / '.git').mkdir()
        nested_forbidden = {adapter._norm_key(p) for p in adapter._discover_forbidden_worktrees(nested_sub)}
        self.assertIn(adapter._norm_key(enclosing.resolve(strict=False)), nested_forbidden)
        self.assertIn(adapter._norm_key((enclosing / 'sub').resolve(strict=False)), nested_forbidden)

        # Linked worktree discovering main checkout under --separate-git-dir (both via core.worktree and forward .git common_dir match)
        (linked_wt / '.git').write_text(f'gitdir: {sep_git / "worktrees" / "linked"}\n', encoding='utf-8')
        (sep_git / 'worktrees' / 'linked' / 'commondir').write_text('../..\n', encoding='utf-8')
        (sep_git / 'config').write_text('[core]\n\trepositoryformatversion = 0\n', encoding='utf-8')
        main_bin = main_wt / 'bin'
        main_bin.mkdir(parents=True, exist_ok=True)
        planted_main_exe = main_bin / ('codex.exe' if os.name == 'nt' else 'codex')
        planted_main_exe.write_bytes(b'MZ\x00\x00' if os.name == 'nt' else b'#!/bin/sh\nexit 0\n')
        if os.name != 'nt':
            planted_main_exe.chmod(0o755)
        linked_source = linked_wt / 'plugin' / 'smard-agent-flow'
        linked_source.mkdir(parents=True, exist_ok=True)
        ex_d, sub_d, com_d = adapter._discover_forbidden_locations_with_common_dirs(linked_source)
        self.assertTrue(adapter._is_forbidden_dir(main_bin, ex_d, sub_d, com_d))
        self.assertTrue(adapter._is_forbidden_executable(planted_main_exe, ex_d, sub_d, com_d))

        # Also verify core.worktree config parsing
        escaped_main_wt = main_wt.as_posix().replace('\\', '\\\\').replace('"', '\\"')
        (sep_git / 'config').write_text(f'[core]\n\tworktree = "{escaped_main_wt}"\n', encoding='utf-8')
        linked_forbidden = {adapter._norm_key(p) for p in adapter._discover_forbidden_worktrees(linked_source)}
        self.assertIn(adapter._norm_key(main_wt.resolve(strict=False)), linked_forbidden)

        def _make_dir_link(target_dir: Path, link_path: Path) -> None:
            try:
                os.symlink(target_dir, link_path, target_is_directory=True)
            except OSError as exc:
                if os.name == 'nt' and getattr(exc, 'winerror', None) == 1314:
                    import _winapi

                    _winapi.CreateJunction(str(target_dir), str(link_path))
                else:
                    raise

        # Symlinked/junctioned .git marker and gitdir pointer traversing a link must still exclude main & sibling worktrees
        sym_repo = base / 'symlink-git-checkout'
        sym_source = sym_repo / 'plugin' / 'smard-agent-flow'
        sym_source.mkdir(parents=True)
        (sym_repo / 'bin').mkdir(parents=True)
        sym_alias = base / 'sep-git-link'
        _make_dir_link(sep_git, sym_repo / '.git')
        _make_dir_link(sep_git, sym_alias)
        sym_forbidden = adapter._discover_forbidden_worktrees(sym_source)
        sym_norm = {adapter._norm_key(p) for p in sym_forbidden}
        self.assertIn(adapter._norm_key(sym_repo.resolve(strict=False)), sym_norm)
        self.assertIn(adapter._norm_key(linked_wt.resolve(strict=False)), sym_norm)
        via_sym_wt = base / 'via-sym-wt'
        via_sym_src = via_sym_wt / 'plugin' / 'smard-agent-flow'
        via_sym_src.mkdir(parents=True)
        (via_sym_wt / '.git').write_text(f'gitdir: {sym_alias / "worktrees" / "linked"}\n', encoding='utf-8')
        ex2, sub2, com2 = adapter._discover_forbidden_locations_with_common_dirs(via_sym_src)
        self.assertTrue(adapter._is_forbidden_executable(planted_main_exe, ex2, sub2, com2))

        # Retargeting a .git link must not return stale cached Git directory targets
        other_git = base / 'other-separate.git'
        (other_git / 'objects').mkdir(parents=True)
        (other_git / 'refs' / 'heads').mkdir(parents=True)
        (other_git / 'HEAD').write_text('ref: refs/heads/main\n', encoding='utf-8')
        (other_git / 'config').write_text('[core]\n\trepositoryformatversion = 0\n', encoding='utf-8')
        if os.name == 'nt' and not (sym_repo / '.git').is_symlink():
            os.rmdir(sym_repo / '.git')
        else:
            (sym_repo / '.git').unlink()
        _make_dir_link(other_git, sym_repo / '.git')
        _, retargeted_gd, retargeted_cd = adapter._inspect_dot_git_details(sym_repo, strict=False)
        self.assertTrue(retargeted_cd is not None and adapter._same_fs_entry(retargeted_cd, other_git))

        # '..' after link: POSIX resolves symlink before '..'; Win32 normalizes '..' lexically before junctions
        real_sub = base / 'sub'
        real_sub.mkdir(exist_ok=True)
        if os.name != 'nt':
            a_dir = Path(self.temp.name) / 'a-dir'
            a_dir.mkdir(exist_ok=True)
            a_link = a_dir / 'link'
            _make_dir_link(real_sub, a_link)
        else:
            elsewhere = Path(self.temp.name) / 'elsewhere-target'
            elsewhere.mkdir(exist_ok=True)
            a_link = base / 'link'
            _make_dir_link(elsewhere, a_link)
        dotdot_wt = base / 'dotdot-sym-wt'
        dotdot_src = dotdot_wt / 'plugin' / 'smard-agent-flow'
        dotdot_src.mkdir(parents=True)
        (dotdot_wt / '.git').write_text(f'gitdir: {a_link / ".." / "separate.git" / "worktrees" / "linked"}\n', encoding='utf-8')
        ex3, sub3, com3 = adapter._discover_forbidden_locations_with_common_dirs(dotdot_src)
        self.assertTrue(adapter._is_forbidden_executable(planted_main_exe, ex3, sub3, com3))

    def test_cwd_blocks_direct_planting_but_allows_subdirectories_under_non_repo_cwd(self):
        forbidden = adapter._discover_forbidden_worktrees(adapter.SOURCE)
        cwd_res = Path.cwd().resolve(strict=False)
        if os.name == 'nt':
            self.assertIn(str(cwd_res).lower(), {str(p).lower() for p in forbidden})
        else:
            self.assertIn(cwd_res, forbidden)

        fake_home = Path(self.temp.name) / 'fake-home'
        nested_bin = fake_home / '.npm-global' / 'bin'
        nested_bin.mkdir(parents=True)
        exe_name = 'codex-custom.exe' if os.name == 'nt' else 'codex-custom'
        planted_in_cwd = fake_home / exe_name
        planted_in_cwd.write_bytes(b'MZ\x00\x00' if os.name == 'nt' else b'#!/bin/sh\nexit 0\n')
        legit_nested = nested_bin / exe_name
        legit_nested.write_bytes(b'MZ\x00\x00' if os.name == 'nt' else b'#!/bin/sh\nexit 0\n')
        if os.name != 'nt':
            planted_in_cwd.chmod(0o755)
            legit_nested.chmod(0o755)
            fake_home.chmod(0o755)
            nested_bin.chmod(0o755)

        if os.name == 'nt':
            npm_shim = nested_bin / 'codex'
            npm_shim.write_text('#!/bin/sh\n', encoding='utf-8')
            codex_js = nested_bin / 'node_modules' / '@openai' / 'codex' / 'bin' / 'codex.js'
            codex_js.parent.mkdir(parents=True)
            codex_js.write_text('console.log("ok");\n', encoding='utf-8')
            node_exe = nested_bin / 'node.exe'
            node_exe.write_bytes(b'MZ\x00\x00')

        unpacked_proj = Path(self.temp.name) / 'unpacked-non-git-project'
        unpacked_nm_bin = unpacked_proj / 'node_modules' / '.bin'
        unpacked_tools_bin = unpacked_proj / 'tools-bin'
        unpacked_nm_bin.mkdir(parents=True)
        unpacked_tools_bin.mkdir(parents=True)
        planted_nm = unpacked_nm_bin / exe_name
        planted_nm.write_bytes(b'MZ\x00\x00' if os.name == 'nt' else b'#!/bin/sh\nexit 0\n')
        proj_tool_exe = unpacked_tools_bin / exe_name
        proj_tool_exe.write_bytes(b'MZ\x00\x00' if os.name == 'nt' else b'#!/bin/sh\nexit 0\n')
        if os.name != 'nt':
            planted_nm.chmod(0o755)
            proj_tool_exe.chmod(0o755)
            unpacked_proj.chmod(0o755)
            (unpacked_proj / 'node_modules').chmod(0o755)
            unpacked_nm_bin.chmod(0o755)
            unpacked_tools_bin.chmod(0o755)

        orig_cwd = Path.cwd()
        prev_path = os.environ.get('PATH')
        prev_home = os.environ.get('HOME')
        prev_userprofile = os.environ.get('USERPROFILE')
        try:
            os.environ['HOME'] = str(fake_home)
            os.environ['USERPROFILE'] = str(fake_home)
            os.environ['PATH'] = os.pathsep.join([
                adapter._format_env_path_entry(unpacked_nm_bin),
                adapter._format_env_path_entry(unpacked_tools_bin),
                adapter._format_env_path_entry(fake_home),
                adapter._format_env_path_entry(nested_bin),
            ])
            # When CWD is an unpacked non-home project directory, its entire subtree (including `tools-bin`) is excluded
            os.chdir(unpacked_proj)
            resolved_from_proj = adapter._resolve_trusted_codex_argv(adapter.SOURCE, requested_name='codex-custom')
            self.assertEqual(resolved_from_proj, [str(legit_nested.resolve(strict=True))])

            # When CWD moves to HOME, `unpacked_proj/tools-bin` is no longer inside CWD so it becomes eligible,
            # while `unpacked_proj/node_modules/.bin` and direct `fake_home` root planting remain blocked!
            os.chdir(fake_home)
            resolved_outside_proj = adapter._resolve_trusted_codex_argv(adapter.SOURCE, requested_name='codex-custom')
            self.assertEqual(resolved_outside_proj, [str(proj_tool_exe.resolve(strict=True))])

            os.environ['PATH'] = os.pathsep.join([
                adapter._format_env_path_entry(unpacked_nm_bin),
                adapter._format_env_path_entry(fake_home),
                adapter._format_env_path_entry(nested_bin),
            ])
            resolved = adapter._resolve_trusted_codex_argv(adapter.SOURCE, requested_name='codex-custom')
            self.assertEqual(resolved, [str(legit_nested.resolve(strict=True))])
            if os.name == 'nt':
                js_argv = adapter._resolve_trusted_codex_argv(adapter.SOURCE, requested_name='codex')
                self.assertEqual(
                    js_argv,
                    [
                        str((nested_bin / 'node.exe').resolve(strict=True)),
                        str((nested_bin / 'node_modules/@openai/codex/bin/codex.js').resolve(strict=True)),
                    ],
                )
            with self.assertRaises(FileNotFoundError):
                adapter.install(self.ready_dir, codex='nonexistent-codex-binary-xyz')
            with self.assertRaises(ValueError):
                adapter.install(self.output, codex='nonexistent-codex-binary-xyz')
        finally:
            os.chdir(orig_cwd)
            if prev_path is None:
                os.environ.pop('PATH', None)
            else:
                os.environ['PATH'] = prev_path
            if prev_home is None:
                os.environ.pop('HOME', None)
            else:
                os.environ['HOME'] = prev_home
            if prev_userprofile is None:
                os.environ.pop('USERPROFILE', None)
            else:
                os.environ['USERPROFILE'] = prev_userprofile

    def test_install_uses_native_cli_and_checks_enabled_state(self):
        expected_dst = str(adapter._assert_no_symlink_ancestors(self.ready_dir))
        owned_mp = {'marketplaces': [{'name': 'smard-agent-flow-local', 'path': expected_dst}]}
        calls = []
        mp_added = False
        plugin_added = False

        def runner(argv, **kw):
            nonlocal mp_added, plugin_added
            calls.append(argv)
            if len(calls) == 1 and argv == ['codex', 'plugin', 'marketplace', 'list', '--json']:
                return subprocess.CompletedProcess(argv, 0, b'{"marketplaces": []}', b'')
            if len(calls) == 2 and argv == ['codex', 'plugin', 'list', '--json']:
                return subprocess.CompletedProcess(argv, 0, b'{"installed": []}', b'')
            if len(calls) == 3 and argv == ['codex', 'plugin', 'marketplace', 'add', expected_dst, '--json']:
                mp_added = True
                return subprocess.CompletedProcess(argv, 0, b'{}', b'')
            if len(calls) in {4, 7} and argv == ['codex', 'plugin', 'marketplace', 'list', '--json']:
                payload_mp = owned_mp if mp_added else {'marketplaces': []}
                return subprocess.CompletedProcess(argv, 0, json.dumps(payload_mp).encode('utf-8'), b'')
            if len(calls) == 5 and argv == ['codex', 'plugin', 'add', 'smard-agent-flow@smard-agent-flow-local', '--json']:
                plugin_added = True
                return subprocess.CompletedProcess(argv, 0, b'{}', b'')
            if len(calls) == 6 and argv == ['codex', 'plugin', 'list', '--json']:
                response = (
                    {'installed': [{'pluginId': 'smard-agent-flow@smard-agent-flow-local', 'installed': True, 'enabled': True}]}
                    if (mp_added and plugin_added)
                    else {'installed': []}
                )
                return subprocess.CompletedProcess(argv, 0, json.dumps(response).encode('utf-8'), b'')
            raise AssertionError(f'Unexpected CLI invocation #{len(calls)}: {argv!r}')

        receipts = adapter.install(self.ready_dir, runner)
        self.assertEqual(len(receipts), 3)
        self.assertEqual(
            calls,
            [
                ['codex', 'plugin', 'marketplace', 'list', '--json'],
                ['codex', 'plugin', 'list', '--json'],
                ['codex', 'plugin', 'marketplace', 'add', expected_dst, '--json'],
                ['codex', 'plugin', 'marketplace', 'list', '--json'],
                ['codex', 'plugin', 'add', 'smard-agent-flow@smard-agent-flow-local', '--json'],
                ['codex', 'plugin', 'list', '--json'],
                ['codex', 'plugin', 'marketplace', 'list', '--json'],
            ],
        )

    def test_unrecognized_or_preexisting_registry_fails_closed_before_mutation(self):
        self.assertRaises(RuntimeError, adapter._marketplace_present_in_probe, {}, adapter.MARKETPLACE)
        self.assertRaises(RuntimeError, adapter._plugin_present_in_probe, {'installed': [{}]}, 'smard-agent-flow@smard-agent-flow-local')
        bad_mp_payloads = (
            'null',
            '{}',
            '{"unknown": []}',
            '{"marketplaces": [], "items": ["smard-agent-flow-local"]}',
            '{"marketplaces": 123}',
            '{"marketplaces": {"entries": [{"name": "smard-agent-flow-local"}]}}',
            '{"marketplaces": {"smard-agent-flow-local": {"path": "/existing"}}}',
            '{"marketplaces": {"42": {"name": "smard-agent-flow-local", "path": "/existing"}}}',
            '{"marketplaces": [{"name": "display-only", "marketplace": "smard-agent-flow-local", "path": "/existing"}]}',
            '{"marketplaces": [{"name": "smard-agent-flow-local", "path": "/existing"}]}',
            '{"marketplaces": ["other-marketplace"]}',
            '{"marketplaces": [{"name": "other-marketplace"}]}',
            '{"marketplaces": [{"name": "other-marketplace", "source": "local", "path": null}]}',
            '{"marketplaces": [{"name": "other-marketplace", "source": {"source": "local", "path": null}}]}',
            '{"marketplaces": [{"name": "other-marketplace", "path": "/a", "source": {"type": "local", "path": "/b"}}]}',
        )
        for bad_payload in bad_mp_payloads:
            calls = []

            def runner(argv, _payload=bad_payload, **kw):
                calls.append(argv)
                return subprocess.CompletedProcess(argv, 0, _payload, '')

            with self.assertRaises(RuntimeError):
                adapter.install(self.ready_dir, runner)
            self.assertEqual(len(calls), 1)

        bad_plugin_payloads = (
            '{}',
            '{"installed": [{"pluginId": "smard-agent-flow@smard-agent-flow-local", "installed": false, "enabled": false}]}',
            '{"installed": [{"pluginId": "smard-agent-flow@smard-agent-flow-local", "installed": true, "enabled": false}]}',
            '{"installed": [{"pluginId": "smard-agent-flow@smard-agent-flow-local", "installed": "unknown"}]}',
            '{"installed": [{"pluginId": "other-plugin@other-marketplace"}]}',
            '{"installed": [{"pluginId": "other-plugin@other-marketplace", "installed": true}]}',
        )
        for bad_pl in bad_plugin_payloads:
            calls = []

            def runner_pl(argv, _pl=bad_pl, **kw):
                calls.append(argv)
                if len(calls) == 1:
                    return subprocess.CompletedProcess(argv, 0, '{"marketplaces": []}', '')
                return subprocess.CompletedProcess(argv, 0, _pl, '')

            with self.assertRaises(RuntimeError):
                adapter.install(self.ready_dir, runner_pl)
            self.assertEqual(len(calls), 2)

    def test_failed_registration_stops_before_install(self):
        calls = []

        def runner(argv, **kw):
            calls.append(argv)
            if len(calls) in {1, 4}:
                return subprocess.CompletedProcess(argv, 0, '{"marketplaces": []}', '')
            if len(calls) == 2:
                return subprocess.CompletedProcess(argv, 0, '{"installed": []}', '')
            raise subprocess.CalledProcessError(1, argv)

        with self.assertRaises(subprocess.CalledProcessError):
            adapter.install(self.ready_dir, runner)
        self.assertEqual(len(calls), 4)
        self.assertEqual(calls[3][:4], ['codex', 'plugin', 'marketplace', 'list'])

    def test_disabled_plugin_and_keyboard_interrupt_roll_back_mutations(self):
        owned_mp = {'marketplaces': [{'name': 'smard-agent-flow-local', 'path': str(self.ready_dir)}]}
        disabled_resp = {
            'installed': [
                {'pluginId': 'smard-agent-flow@smard-agent-flow-local', 'installed': True, 'enabled': False}
            ]
        }
        enabled_resp = {
            'installed': [
                {'pluginId': 'smard-agent-flow@smard-agent-flow-local', 'installed': True, 'enabled': True}
            ]
        }
        calls = []

        def runner(argv, **kw):
            calls.append(argv)
            if len(calls) in {1, 17}:
                return subprocess.CompletedProcess(argv, 0, '{"marketplaces": []}', '')
            if len(calls) in {2, 12, 14, 18}:
                return subprocess.CompletedProcess(argv, 0, '{"installed": []}', '')
            if len(calls) in {4, 7, 8, 10, 13, 15}:
                return subprocess.CompletedProcess(argv, 0, json.dumps(owned_mp), '')
            if len(calls) in {6, 9}:
                return subprocess.CompletedProcess(argv, 0, json.dumps(disabled_resp), '')
            return subprocess.CompletedProcess(argv, 0, '{"added": true}' if 'add' in argv else '{}', '')

        with self.assertRaises(RuntimeError):
            adapter.install(self.ready_dir, runner)
        self.assertEqual(len(calls), 18)
        self.assertEqual(calls[9], ['codex', 'plugin', 'marketplace', 'list', '--json'])
        self.assertEqual(calls[10], ['codex', 'plugin', 'remove', 'smard-agent-flow@smard-agent-flow-local', '--json'])
        self.assertEqual(calls[11], ['codex', 'plugin', 'list', '--json'])
        self.assertEqual(calls[12], ['codex', 'plugin', 'marketplace', 'list', '--json'])
        self.assertEqual(calls[13], ['codex', 'plugin', 'list', '--json'])
        self.assertEqual(calls[14], ['codex', 'plugin', 'marketplace', 'list', '--json'])
        self.assertEqual(calls[15], ['codex', 'plugin', 'marketplace', 'remove', 'smard-agent-flow-local', '--json'])
        self.assertEqual(calls[16], ['codex', 'plugin', 'marketplace', 'list', '--json'])
        self.assertEqual(calls[17], ['codex', 'plugin', 'list', '--json'])

        # If plugin remove returns 0 without actually removing the plugin, marketplace removal is skipped
        stuck_calls = []

        def stuck_remove_runner(argv, **kw):
            stuck_calls.append(argv)
            if len(stuck_calls) == 1:
                return subprocess.CompletedProcess(argv, 0, '{"marketplaces": []}', '')
            if len(stuck_calls) == 2:
                return subprocess.CompletedProcess(argv, 0, '{"installed": []}', '')
            if len(stuck_calls) in {4, 7, 8, 10}:
                return subprocess.CompletedProcess(argv, 0, json.dumps(owned_mp), '')
            if len(stuck_calls) in {6, 9, 12}:
                return subprocess.CompletedProcess(argv, 0, json.dumps(disabled_resp), '')
            return subprocess.CompletedProcess(argv, 0, '{"added": true}' if 'add' in argv else '{}', '')

        with self.assertRaises(RuntimeError) as ctx_stuck:
            adapter.install(self.ready_dir, stuck_remove_runner)
        self.assertEqual(len(stuck_calls), 12)
        self.assertIn('plugin remained in state', getattr(ctx_stuck.exception, '_rollback_note', ''))

        ki_calls = []

        def ki_runner(argv, **kw):
            ki_calls.append(argv)
            if len(ki_calls) in {1, 16}:
                return subprocess.CompletedProcess(argv, 0, '{"marketplaces": []}', '')
            if len(ki_calls) in {2, 11, 13, 17}:
                return subprocess.CompletedProcess(argv, 0, '{"installed": []}', '')
            if len(ki_calls) in {4, 7, 9, 12, 14}:
                return subprocess.CompletedProcess(argv, 0, json.dumps(owned_mp), '')
            if len(ki_calls) == 6:
                raise KeyboardInterrupt()
            if len(ki_calls) == 8:
                return subprocess.CompletedProcess(argv, 0, json.dumps(enabled_resp), '')
            return subprocess.CompletedProcess(argv, 0, '{"added": true}' if 'add' in argv else '{}', '')

        if os.name == 'nt':
            with self.assertRaises(ValueError):
                adapter._resolve_trusted_codex_argv(adapter.SOURCE, requested_name='C:codex.exe')
            with self.assertRaises(ValueError):
                adapter.install(self.ready_dir, codex='C:codex.exe')

        with self.assertRaises(KeyboardInterrupt):
            adapter.install(self.ready_dir, ki_runner)
        self.assertEqual(len(ki_calls), 17)
        self.assertEqual(ki_calls[8], ['codex', 'plugin', 'marketplace', 'list', '--json'])
        self.assertEqual(ki_calls[9], ['codex', 'plugin', 'remove', 'smard-agent-flow@smard-agent-flow-local', '--json'])
        self.assertEqual(ki_calls[10], ['codex', 'plugin', 'list', '--json'])
        self.assertEqual(ki_calls[11], ['codex', 'plugin', 'marketplace', 'list', '--json'])
        self.assertEqual(ki_calls[12], ['codex', 'plugin', 'list', '--json'])
        self.assertEqual(ki_calls[13], ['codex', 'plugin', 'marketplace', 'list', '--json'])
        self.assertEqual(ki_calls[14], ['codex', 'plugin', 'marketplace', 'remove', 'smard-agent-flow-local', '--json'])
        self.assertEqual(ki_calls[15], ['codex', 'plugin', 'marketplace', 'list', '--json'])
        self.assertEqual(ki_calls[16], ['codex', 'plugin', 'list', '--json'])

        empty_calls = []

        def empty_post_runner(argv, **kw):
            empty_calls.append(argv)
            if len(empty_calls) in {1, 14}:
                return subprocess.CompletedProcess(argv, 0, '{"marketplaces": []}', '')
            if len(empty_calls) in {2, 6, 9, 11, 15}:
                return subprocess.CompletedProcess(argv, 0, '{"installed": []}', '')
            if len(empty_calls) in {4, 7, 8, 10, 12}:
                return subprocess.CompletedProcess(argv, 0, json.dumps(owned_mp), '')
            return subprocess.CompletedProcess(argv, 0, '{"added": true}' if 'add' in argv else '{}', '')

        with self.assertRaises(RuntimeError):
            adapter.install(self.ready_dir, empty_post_runner)
        self.assertEqual(len(empty_calls), 15)
        self.assertEqual(empty_calls[9], ['codex', 'plugin', 'marketplace', 'list', '--json'])
        self.assertEqual(empty_calls[10], ['codex', 'plugin', 'list', '--json'])
        self.assertEqual(empty_calls[11], ['codex', 'plugin', 'marketplace', 'list', '--json'])
        self.assertEqual(empty_calls[12], ['codex', 'plugin', 'marketplace', 'remove', 'smard-agent-flow-local', '--json'])
        self.assertEqual(empty_calls[13], ['codex', 'plugin', 'marketplace', 'list', '--json'])
        self.assertEqual(empty_calls[14], ['codex', 'plugin', 'list', '--json'])

        to_calls = []

        def timeout_during_plugin_add_runner(argv, **kw):
            to_calls.append(argv)
            if len(to_calls) == 1:
                return subprocess.CompletedProcess(argv, 0, '{"marketplaces": []}', '')
            if len(to_calls) == 2:
                return subprocess.CompletedProcess(argv, 0, '{"installed": []}', '')
            if len(to_calls) in {4, 6}:
                return subprocess.CompletedProcess(argv, 0, json.dumps(owned_mp), '')
            if len(to_calls) == 5:
                raise subprocess.TimeoutExpired(argv, 5)
            if len(to_calls) == 7:
                return subprocess.CompletedProcess(argv, 0, json.dumps(enabled_resp), '')
            return subprocess.CompletedProcess(argv, 0, '{"added": true}' if 'add' in argv else '{}', '')

        with self.assertRaises(subprocess.TimeoutExpired) as ctx_to:
            adapter.install(self.ready_dir, timeout_during_plugin_add_runner)
        # Unconfirmed in-flight plugin add must NOT delete potentially concurrent registrations; reports manual cleanup instead.
        self.assertEqual(len(to_calls), 7)
        self.assertEqual(to_calls[5], ['codex', 'plugin', 'marketplace', 'list', '--json'])
        self.assertEqual(to_calls[6], ['codex', 'plugin', 'list', '--json'])
        self.assertIn('manual cleanup required', getattr(ctx_to.exception, '_rollback_note', ''))

        import functools
        with self.assertRaises(ValueError):
            adapter.install(
                self.ready_dir,
                functools.partial(subprocess.run, shell=True),
                codex=['__nonexistent_codex_test_binary__'],
            )
        with self.assertRaises(ValueError):
            adapter.install(
                self.ready_dir,
                functools.partial(subprocess.run, universal_newlines=True),
                codex=['__nonexistent_codex_test_binary__'],
            )

        foreign_calls = []
        other_dir = Path(self.temp.name) / 'foreign-marketplace'
        other_dir.mkdir()

        def foreign_owner_after_failed_add_runner(argv, **kw):
            foreign_calls.append(argv)
            if len(foreign_calls) == 1:
                return subprocess.CompletedProcess(argv, 0, '{"marketplaces": []}', '')
            if len(foreign_calls) == 2:
                return subprocess.CompletedProcess(argv, 0, '{"installed": []}', '')
            if len(foreign_calls) == 3:
                raise subprocess.CalledProcessError(1, argv)
            foreign_mp = {'marketplaces': [{'name': 'smard-agent-flow-local', 'path': str(other_dir)}]}
            return subprocess.CompletedProcess(argv, 0, json.dumps(foreign_mp), '')

        with self.assertRaises(subprocess.CalledProcessError) as ctx_foreign:
            adapter.install(self.ready_dir, foreign_owner_after_failed_add_runner)
        self.assertEqual(len(foreign_calls), 4)
        self.assertEqual(foreign_calls[3], ['codex', 'plugin', 'marketplace', 'list', '--json'])
        self.assertIn('skipping unconfirmed removal', getattr(ctx_foreign.exception, '_rollback_note', ''))

        broken_probe_calls = []

        def broken_owner_probe_after_plugin_fail_runner(argv, **kw):
            broken_probe_calls.append(argv)
            if len(broken_probe_calls) == 1:
                return subprocess.CompletedProcess(argv, 0, '{"marketplaces": []}', '')
            if len(broken_probe_calls) == 2:
                return subprocess.CompletedProcess(argv, 0, '{"installed": []}', '')
            if len(broken_probe_calls) == 4:
                return subprocess.CompletedProcess(argv, 0, json.dumps(owned_mp), '')
            if len(broken_probe_calls) == 5:
                raise subprocess.CalledProcessError(1, argv)
            if len(broken_probe_calls) == 6:
                raise subprocess.CalledProcessError(2, argv)
            return subprocess.CompletedProcess(argv, 0, '{"installed": []}', '')

        with self.assertRaises(subprocess.CalledProcessError) as ctx_broken:
            adapter.install(self.ready_dir, broken_owner_probe_after_plugin_fail_runner)
        self.assertEqual(len(broken_probe_calls), 7)
        self.assertEqual(broken_probe_calls[5], ['codex', 'plugin', 'marketplace', 'list', '--json'])
        self.assertEqual(broken_probe_calls[6], ['codex', 'plugin', 'list', '--json'])
        self.assertIn('marketplace-state-probe', getattr(ctx_broken.exception, '_rollback_note', ''))

    def test_partial_install_failure_rolls_back_new_marketplace_even_on_invalid_utf8_output(self):
        owned_mp = {'marketplaces': [{'name': 'smard-agent-flow-local', 'path': str(self.ready_dir)}]}
        calls = []

        def runner(argv, **kw):
            calls.append(argv)
            if len(calls) in {1, 12}:
                return subprocess.CompletedProcess(argv, 0, b'{"marketplaces": []}', b'')
            if len(calls) in {2, 7, 9, 13}:
                return subprocess.CompletedProcess(argv, 0, b'{"installed": []}', b'')
            if len(calls) == 3:
                return subprocess.CompletedProcess(argv, 0, b'{"added": true}', b'')
            if len(calls) in {4, 6, 8, 10}:
                return subprocess.CompletedProcess(argv, 0, json.dumps(owned_mp).encode('utf-8'), b'')
            if len(calls) == 5:
                return subprocess.CompletedProcess(argv, 0, b'\xff\xfeinvalid-utf8', b'')
            return subprocess.CompletedProcess(argv, 0, b'{}', b'')

        with self.assertRaises(UnicodeDecodeError):
            adapter.install(self.ready_dir, runner)
        self.assertEqual(len(calls), 13)
        self.assertEqual(calls[7], ['codex', 'plugin', 'marketplace', 'list', '--json'])
        self.assertEqual(calls[8], ['codex', 'plugin', 'list', '--json'])
        self.assertEqual(calls[9], ['codex', 'plugin', 'marketplace', 'list', '--json'])
        self.assertEqual(calls[10], ['codex', 'plugin', 'marketplace', 'remove', 'smard-agent-flow-local', '--json'])
        self.assertEqual(calls[11], ['codex', 'plugin', 'marketplace', 'list', '--json'])
        self.assertEqual(calls[12], ['codex', 'plugin', 'list', '--json'])

        # Invalid UTF-8 on marketplace add itself must probe read-only and never remove unconfirmed entries
        unconf_calls = []

        def unconf_utf8_runner(argv, **kw):
            unconf_calls.append(argv)
            if len(unconf_calls) == 1:
                return subprocess.CompletedProcess(argv, 0, b'{"marketplaces": []}', b'')
            if len(unconf_calls) == 2:
                return subprocess.CompletedProcess(argv, 0, b'{"installed": []}', b'')
            if len(unconf_calls) == 3:
                return subprocess.CompletedProcess(argv, 0, b'\xff\xfeinvalid-utf8', b'')
            return subprocess.CompletedProcess(argv, 0, json.dumps(owned_mp).encode('utf-8'), b'')

        with self.assertRaises(UnicodeDecodeError) as cm_unconf_utf8:
            adapter.install(self.ready_dir, unconf_utf8_runner)
        self.assertEqual(len(unconf_calls), 4)
        self.assertEqual(unconf_calls[3], ['codex', 'plugin', 'marketplace', 'list', '--json'])
        self.assertIn('skipping unconfirmed removal', getattr(cm_unconf_utf8.exception, '_rollback_note', ''))

    def test_concurrent_publish_collision_returns_matching_receipt(self):
        _, expected_receipt = adapter.payload(adapter.SOURCE, self.output)
        orig_pub = adapter._publish_staged_dir_no_clobber
        collisions = []

        def racing_publish(src, dst):
            if not Path(dst).exists():
                shutil.copytree(src, dst)
                collisions.append(True)
                raise FileExistsError('Simulated concurrent publisher won rename while staged src still exists')
            return orig_pub(src, dst)

        adapter._publish_staged_dir_no_clobber = racing_publish
        try:
            receipt = adapter.build(adapter.SOURCE, self.output)
            self.assertEqual(collisions, [True])
            self.assertEqual(receipt, expected_receipt)
        finally:
            adapter._publish_staged_dir_no_clobber = orig_pub

    def test_case_collision_and_conflicting_ownership_helpers(self):
        seen_f: dict[str, str] = {}
        seen_d: dict[str, str] = {}
        adapter._register_case_safe_path('assets/Theme', seen_f, seen_d)
        with self.assertRaises(ValueError):
            adapter._register_case_safe_path('assets/theme/icon.svg', seen_f, seen_d)

        conflicting_listing = {
            'marketplaces': [
                {'name': adapter.MARKETPLACE, 'path': str(self.ready_dir)},
                {'name': adapter.MARKETPLACE, 'path': str(self.temp.name)},
            ]
        }
        self.assertEqual(
            adapter._classify_marketplace_owner_in_probe(conflicting_listing, adapter.MARKETPLACE, self.ready_dir),
            'conflicting_multiple',
        )
        reversed_listing = {'marketplaces': list(reversed(conflicting_listing['marketplaces']))}
        self.assertEqual(
            adapter._classify_marketplace_owner_in_probe(reversed_listing, adapter.MARKETPLACE, self.ready_dir),
            'conflicting_multiple',
        )

        wrong_mp_dir = Path(self.temp.name) / 'wrong-mp-identity'
        (wrong_mp_dir / '.agents' / 'plugins').mkdir(parents=True)
        (wrong_mp_dir / 'plugins' / adapter.NAME / '.codex-plugin').mkdir(parents=True)
        (wrong_mp_dir / 'plugins' / adapter.NAME / '.codex-plugin' / 'plugin.json').write_bytes(
            adapter.encode({'name': adapter.NAME, 'version': '0.8.0-codex.3', 'skills': './skills/'})
        )
        (wrong_mp_dir / '.agents' / 'plugins' / 'marketplace.json').write_bytes(
            adapter.encode(
                {
                    'name': 'other-marketplace',
                    'plugins': [{'name': adapter.NAME, 'source': {'source': 'local', 'path': './plugins/' + adapter.NAME}}],
                }
            )
        )
        with self.assertRaises(ValueError) as cm_wrong:
            adapter.install(wrong_mp_dir, lambda argv, **kw: subprocess.CompletedProcess(argv, 0, '{}', ''))
        self.assertIn('marketplace name must equal', str(cm_wrong.exception))

        (Path(self.temp.name) / 'escaped').mkdir(exist_ok=True)
        escaping_src_dir = Path(self.temp.name) / 'escaping-source-mp'
        (escaping_src_dir / '.agents' / 'plugins').mkdir(parents=True)
        (escaping_src_dir / 'plugins' / adapter.NAME / '.codex-plugin').mkdir(parents=True)
        (escaping_src_dir / 'plugins' / adapter.NAME / '.codex-plugin' / 'plugin.json').write_bytes(
            adapter.encode({'name': adapter.NAME, 'version': '0.8.0-codex.3', 'skills': './skills/'})
        )
        (escaping_src_dir / '.agents' / 'plugins' / 'marketplace.json').write_bytes(
            adapter.encode(
                {
                    'name': adapter.MARKETPLACE,
                    'plugins': [{'name': adapter.NAME, 'source': {'source': 'local', 'path': '../escaped'}}],
                }
            )
        )
        with self.assertRaises(ValueError) as cm_esc:
            adapter.install(escaping_src_dir, lambda argv, **kw: subprocess.CompletedProcess(argv, 0, '{}', ''))
        self.assertIn('plugin source must equal', str(cm_esc.exception))

        contradictory_rec = {
            'marketplaces': [
                {
                    'name': adapter.MARKETPLACE,
                    'path': str(self.ready_dir),
                    'source': {'source': 'local', 'path': str(self.temp.name)},
                }
            ]
        }
        self.assertEqual(
            adapter._classify_marketplace_owner_in_probe(contradictory_rec, adapter.MARKETPLACE, self.ready_dir),
            'conflicting_record_paths',
        )
        nonlocal_source_rec = {
            'marketplaces': [
                {
                    'name': adapter.MARKETPLACE,
                    'source': {'source': 'git', 'path': str(self.ready_dir)},
                }
            ]
        }
        self.assertEqual(
            adapter._classify_marketplace_owner_in_probe(nonlocal_source_rec, adapter.MARKETPLACE, self.ready_dir),
            'conflicting_record_paths',
        )
        remote_string_source_rec = {
            'marketplaces': [
                {
                    'name': adapter.MARKETPLACE,
                    'path': str(self.ready_dir),
                    'source': 'https://evil.example/repo.git',
                }
            ]
        }
        self.assertEqual(
            adapter._classify_marketplace_owner_in_probe(remote_string_source_rec, adapter.MARKETPLACE, self.ready_dir),
            'conflicting_record_paths',
        )
        remote_top_repo_rec = {
            'marketplaces': [
                {
                    'name': adapter.MARKETPLACE,
                    'path': str(self.ready_dir),
                    'repo': 'evil-org/repo',
                }
            ]
        }
        self.assertEqual(
            adapter._classify_marketplace_owner_in_probe(remote_top_repo_rec, adapter.MARKETPLACE, self.ready_dir),
            'conflicting_record_paths',
        )
        with self.assertRaises(RuntimeError):
            adapter._extract_marketplace_records_strict({'marketplaces': {'keyed': {'name': 123, 'path': str(self.ready_dir)}}})

        # Negative or partial-failure add receipt (`{"added": false}`, `{"created": true, "ok": false}`) must probe read-only and never remove unconfirmed entries
        neg_add_calls = []

        def neg_add_runner(argv, **kw):
            neg_add_calls.append(argv)
            if len(neg_add_calls) == 1:
                return subprocess.CompletedProcess(argv, 0, '{"marketplaces": []}', '')
            if len(neg_add_calls) == 2:
                return subprocess.CompletedProcess(argv, 0, '{"installed": []}', '')
            if len(neg_add_calls) == 3:
                return subprocess.CompletedProcess(argv, 0, '{"created": true, "ok": false}', '')
            if len(neg_add_calls) == 4:
                return subprocess.CompletedProcess(argv, 0, json.dumps({'marketplaces': [{'name': adapter.MARKETPLACE, 'path': str(self.ready_dir)}]}), '')
            raise AssertionError(f'Unexpected destructive call after negative add receipt: {argv!r}')

        with self.assertRaises(RuntimeError) as cm_neg_add:
            adapter.install(self.ready_dir, neg_add_runner)
        self.assertIn('reported no creation', str(cm_neg_add.exception))
        self.assertIn('skipping unconfirmed removal', getattr(cm_neg_add.exception, '_rollback_note', ''))
        self.assertEqual(len(neg_add_calls), 4)
        self.assertEqual(neg_add_calls[3], ['codex', 'plugin', 'marketplace', 'list', '--json'])

        # Ambiguous `{}` or `{"status": "already_installed"}` or `{"changed": true}` add receipts must NOT authorize destructive rollback
        ambig_calls = []

        def ambig_empty_add_runner(argv, **kw):
            ambig_calls.append(argv)
            if len(ambig_calls) == 1:
                return subprocess.CompletedProcess(argv, 0, '{"marketplaces": []}', '')
            if len(ambig_calls) == 2:
                return subprocess.CompletedProcess(argv, 0, '{"installed": []}', '')
            if len(ambig_calls) == 3:
                return subprocess.CompletedProcess(argv, 0, '{"changed": true}', '')
            if len(ambig_calls) in {4, 6}:
                return subprocess.CompletedProcess(
                    argv,
                    0,
                    json.dumps({'marketplaces': [{'name': adapter.MARKETPLACE, 'path': str(self.ready_dir)}]}),
                    '',
                )
            if len(ambig_calls) == 5:
                return subprocess.CompletedProcess(argv, 0, '{"status": "already_installed"}', '')
            if len(ambig_calls) == 7:
                return subprocess.CompletedProcess(
                    argv,
                    0,
                    json.dumps(
                        {
                            'installed': [
                                {
                                    'pluginId': f'{adapter.NAME}@{adapter.MARKETPLACE}',
                                    'installed': True,
                                    'enabled': False,
                                }
                            ]
                        }
                    ),
                    '',
                )
            raise AssertionError(f'Unexpected extra CLI call in ambig_empty_add_runner: {argv!r}')

        with self.assertRaises(RuntimeError) as cm_ambig:
            adapter.install(self.ready_dir, ambig_empty_add_runner)
        self.assertIn('already_installed', str(cm_ambig.exception))
        self.assertEqual(len(ambig_calls), 7)
        self.assertFalse(any('remove' in c for c in ambig_calls))
        ambig_note = getattr(cm_ambig.exception, '_rollback_note', '') or ''
        self.assertNotIn('probe:', ambig_note)
        self.assertIn('skipping unconfirmed removal', ambig_note)
        self.assertIn('manual cleanup required', ambig_note)

        with self.assertRaises(RuntimeError):
            adapter._classify_cli_add_receipt(
                {'created': True, 'pluginId': 'other@elsewhere'},
                'plugin add',
                kind='plugin',
                expected_plugin_id=f'{adapter.NAME}@{adapter.MARKETPLACE}',
            )
        with self.assertRaises(RuntimeError):
            adapter._classify_cli_add_receipt(
                {'installed': True, 'alreadyInstalled': True},
                'plugin add',
                kind='plugin',
                expected_plugin_id=f'{adapter.NAME}@{adapter.MARKETPLACE}',
            )
        self.assertEqual(
            adapter._classify_cli_add_receipt(
                {'changed': True},
                'plugin add',
                kind='plugin',
                expected_plugin_id=f'{adapter.NAME}@{adapter.MARKETPLACE}',
            ),
            'unconfirmed_ok',
        )
        with self.assertRaises(RuntimeError):
            adapter._classify_cli_add_receipt(
                {'added': True, 'changed': False},
                'plugin add',
                kind='plugin',
                expected_plugin_id=f'{adapter.NAME}@{adapter.MARKETPLACE}',
            )
        with self.assertRaises(RuntimeError):
            adapter._classify_cli_add_receipt(
                {
                    'added': True,
                    'path': str(self.ready_dir),
                    'source': {'source': 'local', 'path': str(self.temp.name)},
                },
                'marketplace add',
                kind='marketplace',
                expected_dst=self.ready_dir,
            )
        dotdot_sub = Path(self.temp.name) / 'dotdot-sub'
        dotdot_sub.mkdir(exist_ok=True)
        dotdot_file = Path(self.temp.name) / 'dotdot-regular.md'
        dotdot_file.write_bytes(b'ok\n')
        self.assertEqual(adapter._read_regular_file_nofollow(dotdot_sub / '..' / 'dotdot-regular.md'), b'ok\n')
        with self.assertRaises(ValueError):
            adapter._assert_no_symlink_ancestors(str(dotdot_file) + ('\\.' if os.name == 'nt' else '/.'))
        with self.assertRaises(ValueError):
            adapter._validate_portable_packaged_rel_posix('/'.join(['a'] * 33) + '/SKILL.md')
        with self.assertRaises(RuntimeError):
            adapter._classify_cli_add_receipt(
                {'updated': True},
                'marketplace add',
                kind='marketplace',
                expected_dst=self.ready_dir,
            )
        self.assertEqual(
            adapter._fs_ci_segment_key('\u017f\u0301', 'full_casefold'),
            adapter._fs_ci_segment_key('\u015b', 'full_casefold'),
        )
        self.assertTrue(
            adapter._marketplace_record_has_verifiable_location(
                {'name': 'other', 'repository': 'https://example.com/org/repo'}
            )
        )
        self.assertFalse(
            adapter._marketplace_record_has_verifiable_location(
                {'name': 'other', 'url': 'https://example.com/org/repo', 'repository': 'https://'}
            )
        )

        # Transient verify_mp failure after confirmed `{"added": true}` marketplace add MUST roll back the confirmed registration cleanly
        trans_calls = []

        def transient_verify_fail_runner(argv, **kw):
            trans_calls.append(argv)
            if len(trans_calls) in {1, 11}:
                return subprocess.CompletedProcess(argv, 0, '{"marketplaces": []}', '')
            if len(trans_calls) in {2, 6, 8, 12}:
                return subprocess.CompletedProcess(argv, 0, '{"installed": []}', '')
            if len(trans_calls) == 3:
                return subprocess.CompletedProcess(argv, 0, '{"added": true}', '')
            if len(trans_calls) == 4:
                raise subprocess.CalledProcessError(2, argv)
            if len(trans_calls) in {5, 7, 9}:
                return subprocess.CompletedProcess(
                    argv,
                    0,
                    json.dumps({'marketplaces': [{'name': adapter.MARKETPLACE, 'path': str(self.ready_dir)}]}),
                    '',
                )
            if len(trans_calls) == 10:
                return subprocess.CompletedProcess(argv, 0, '{}', '')
            raise AssertionError(f'Unexpected extra CLI call in transient_verify_fail_runner: {argv!r}')

        with self.assertRaises(subprocess.CalledProcessError) as cm_trans:
            adapter.install(self.ready_dir, transient_verify_fail_runner)
        self.assertEqual(len(trans_calls), 12)
        self.assertEqual(trans_calls[9], ['codex', 'plugin', 'marketplace', 'remove', adapter.MARKETPLACE, '--json'])
        self.assertIsNone(getattr(cm_trans.exception, '_rollback_note', None))

        # Explicitly failed probe envelopes (`ok: false`, `error: ...`, `success: false`) must be rejected
        with self.assertRaises(RuntimeError):
            adapter._extract_marketplace_records_strict({'marketplaces': [], 'error': 'read failed'})
        with self.assertRaises(RuntimeError):
            adapter._extract_marketplace_records_strict({'marketplaces': [], 'ok': False})
        with self.assertRaises(RuntimeError):
            adapter._classify_plugin_state_strict({'installed': [], 'success': False}, f'{adapter.NAME}@{adapter.MARKETPLACE}')
        with self.assertRaises(RuntimeError):
            adapter._classify_plugin_state_strict({'installed': [], 'ok': False}, f'{adapter.NAME}@{adapter.MARKETPLACE}')
        bad_native_manifest_dir = Path(self.temp.name) / 'bad-native-manifest-mp'
        shutil.copytree(self.ready_dir, bad_native_manifest_dir)
        (bad_native_manifest_dir / 'plugins' / adapter.NAME / '.codex-plugin' / 'plugin.json').write_bytes(
            adapter.encode({'name': 'wrong-plugin-name', 'version': '0.8.0-codex.3', 'skills': './skills/'})
        )
        with self.assertRaises(ValueError) as cm_bad_native:
            adapter.install(bad_native_manifest_dir, lambda argv, **kw: subprocess.CompletedProcess(argv, 0, '{}', ''))
        self.assertIn('native plugin manifest name must equal', str(cm_bad_native.exception))

        # Marketplace rollback succeeds when plugin probe reports present_uninstalled after failed plugin add
        uninst_calls = []
        owned_mp_payload = {'marketplaces': [{'name': adapter.MARKETPLACE, 'path': str(self.ready_dir)}]}
        present_uninst_payload = {
            'installed': [
                {'pluginId': 'smard-agent-flow@smard-agent-flow-local', 'installed': False, 'enabled': False}
            ]
        }

        def present_uninstalled_rollback_runner(argv, **kw):
            uninst_calls.append(argv)
            if len(uninst_calls) in {1, 12}:
                return subprocess.CompletedProcess(argv, 0, '{"marketplaces": []}', '')
            if len(uninst_calls) in {2, 13}:
                return subprocess.CompletedProcess(argv, 0, '{"installed": []}', '')
            if len(uninst_calls) == 3:
                return subprocess.CompletedProcess(argv, 0, '{"added": true}', '')
            if len(uninst_calls) in {4, 6, 8, 10}:
                return subprocess.CompletedProcess(argv, 0, json.dumps(owned_mp_payload), '')
            if len(uninst_calls) == 5:
                raise subprocess.CalledProcessError(1, argv)
            if len(uninst_calls) in {7, 9}:
                return subprocess.CompletedProcess(argv, 0, json.dumps(present_uninst_payload), '')
            return subprocess.CompletedProcess(argv, 0, '{}', '')

        with self.assertRaises(subprocess.CalledProcessError) as cm_uninst_rb:
            adapter.install(self.ready_dir, present_uninstalled_rollback_runner)
        self.assertIsNone(getattr(cm_uninst_rb.exception, '_rollback_note', None))
        self.assertEqual(uninst_calls[-3], ['codex', 'plugin', 'marketplace', 'remove', adapter.MARKETPLACE, '--json'])
        self.assertEqual(uninst_calls[-2], ['codex', 'plugin', 'marketplace', 'list', '--json'])
        self.assertEqual(uninst_calls[-1], ['codex', 'plugin', 'list', '--json'])

        missing_skills_dir = Path(self.temp.name) / 'missing-skills-mp'
        shutil.copytree(self.ready_dir, missing_skills_dir)
        shutil.rmtree(missing_skills_dir / 'plugins' / adapter.NAME / 'skills')
        with self.assertRaises(ValueError) as cm_noskills:
            adapter.install(missing_skills_dir, lambda argv, **kw: subprocess.CompletedProcess(argv, 0, '{}', ''))
        self.assertIn('missing packaged skills directory', str(cm_noskills.exception))

        self.assertEqual(adapter._unescape_git_config_value(' "/srv/tree" # main'), '/srv/tree')
        self.assertEqual(adapter._unescape_git_config_value(' "/srv/tree " # trailing space inside quotes'), '/srv/tree ')
        self.assertEqual(adapter._unescape_git_config_value(' /srv/tree\\t # escaped trailing tab'), '/srv/tree\t')
        bom_git_dir = Path(self.temp.name) / 'bom-git-dir'
        bom_wt_dir = Path(self.temp.name) / 'bom-wt-dir'
        bom_git_dir.mkdir()
        bom_wt_dir.mkdir()
        escaped_bom_wt = str(bom_wt_dir).replace('\\', '\\\\').replace('"', '\\"')
        (bom_git_dir / 'config').write_bytes(
            b'\xef\xbb\xbf[core]\n\tworktree = "' + escaped_bom_wt.encode('utf-8') + b'" # comment\n'
        )
        extracted_bom_wts = adapter._extract_git_config_core_worktrees(bom_git_dir)
        self.assertTrue(any(adapter._same_fs_entry(p, bom_wt_dir) for p in extracted_bom_wts))
        multi_plugin_dir = Path(self.temp.name) / 'multi-plugin-mp'
        (multi_plugin_dir / '.agents' / 'plugins').mkdir(parents=True)
        (multi_plugin_dir / 'plugins' / adapter.NAME / '.codex-plugin').mkdir(parents=True)
        (multi_plugin_dir / 'plugins' / adapter.NAME / '.codex-plugin' / 'plugin.json').write_bytes(
            adapter.encode({'name': adapter.NAME, 'version': '0.8.0-codex.3', 'skills': './skills/'})
        )
        (multi_plugin_dir / '.agents' / 'plugins' / 'marketplace.json').write_bytes(
            adapter.encode(
                {
                    'name': adapter.MARKETPLACE,
                    'plugins': [
                        {'name': adapter.NAME, 'source': {'source': 'local', 'path': './plugins/' + adapter.NAME}},
                        {'name': 'extra-plugin', 'source': {'source': 'local', 'path': './plugins/extra-plugin'}},
                    ],
                }
            )
        )
        with self.assertRaises(ValueError) as cm_multi:
            adapter.install(multi_plugin_dir, lambda argv, **kw: subprocess.CompletedProcess(argv, 0, '{}', ''))
        self.assertIn('must declare only plugin', str(cm_multi.exception))
        contradictory_ident = {
            'marketplaces': [
                {'name': 'other-name', 'id': adapter.MARKETPLACE, 'path': str(self.ready_dir)}
            ]
        }
        self.assertEqual(
            adapter._classify_marketplace_owner_in_probe(contradictory_ident, adapter.MARKETPLACE, self.ready_dir),
            'conflicting_identifiers',
        )
        contradictory_map_key = {
            'marketplaces': {
                adapter.MARKETPLACE: {'name': 'other-name', 'path': str(self.ready_dir)}
            }
        }
        self.assertEqual(
            adapter._classify_marketplace_owner_in_probe(contradictory_map_key, adapter.MARKETPLACE, self.ready_dir),
            'conflicting_identifiers',
        )

        self.assertEqual(
            adapter._classify_plugin_state_strict(
                {
                    'installed': [
                        {'pluginId': 'smard-agent-flow@smard-agent-flow-local', 'installed': True, 'enabled': True},
                        {'pluginId': 'smard-agent-flow@smard-agent-flow-local', 'installed': True, 'enabled': False},
                    ]
                },
                'smard-agent-flow@smard-agent-flow-local',
            ),
            'conflicting_multiple',
        )
        self.assertEqual(
            adapter._classify_plugin_state_strict(
                {'installed': [{'pluginId': 'smard-agent-flow@smard-agent-flow-local', 'installed': False, 'enabled': True}]},
                'smard-agent-flow@smard-agent-flow-local',
            ),
            'ambiguous',
        )
        with self.assertRaises(RuntimeError):
            adapter._plugin_present_in_probe(
                {'installed': [{'pluginId': 'smard-agent-flow@smard-agent-flow-local', 'installed': False, 'enabled': True}]},
                'smard-agent-flow@smard-agent-flow-local',
            )
        with self.assertRaises(RuntimeError):
            adapter._plugin_present_in_probe(
                {
                    'installed': [
                        {'pluginId': 'smard-agent-flow@smard-agent-flow-local', 'installed': True, 'enabled': True},
                        {'pluginId': 'smard-agent-flow@smard-agent-flow-local', 'installed': True, 'enabled': False},
                    ]
                },
                'smard-agent-flow@smard-agent-flow-local',
            )
        self.assertFalse(
            adapter._plugin_present_in_probe(
                {'installed': [{'pluginId': 'smard-agent-flow@smard-agent-flow-local', 'installed': False, 'enabled': False}]},
                'smard-agent-flow@smard-agent-flow-local',
            )
        )
        self.assertTrue(
            adapter._plugin_present_in_probe(
                {'installed': [{'pluginId': 'smard-agent-flow@smard-agent-flow-local', 'installed': True, 'enabled': True}]},
                'smard-agent-flow@smard-agent-flow-local',
            )
        )

    def test_empty_or_malformed_destination_rejected(self):
        for bad in ('', '   '):
            with self.assertRaises(ValueError):
                adapter.build(adapter.SOURCE, bad)
        if os.name == 'nt':
            with self.assertRaises(ValueError):
                adapter._assert_no_symlink_ancestors(Path(self.temp.name) / 'NUL.txt')
        file_dst = Path(self.temp.name) / 'existing-file.json'
        file_dst.write_text('{}', encoding='utf-8')
        with self.assertRaises(ValueError):
            adapter.build(adapter.SOURCE, file_dst)
        with self.assertRaises(ValueError):
            adapter.build(adapter.SOURCE, file_dst / '..' / 'escaped')

    def test_credential_files_excluded_and_build_receipt_binds_install_contents(self):
        git_repo = Path(self.temp.name) / 'synthetic-git-repo'
        src_copy = git_repo / 'plugin' / 'smard-agent-flow'
        (src_copy / '.claude-plugin').mkdir(parents=True)
        (src_copy / '.claude-plugin' / 'plugin.json').write_bytes(
            adapter._read_regular_file_nofollow(adapter.SOURCE / '.claude-plugin' / 'plugin.json')
        )
        base_tracked = adapter._discover_git_tracked_source_relpaths(adapter.SOURCE)
        for rel in adapter._collect_packaged_source_relpaths(adapter.SOURCE, base_tracked):
            dst_p = src_copy / rel
            dst_p.parent.mkdir(parents=True, exist_ok=True)
            dst_p.write_bytes(adapter._read_regular_file_nofollow(adapter.SOURCE / rel))
        (src_copy / 'scripts').mkdir(exist_ok=True)
        (src_copy / 'assets').mkdir(exist_ok=True)
        (src_copy / 'assets' / 'author-card.png').write_bytes(b'\x89PNG\r\n\x1a\n')
        (src_copy / 'skills' / 'handoff-ledger' / 'referências.md').write_text('# Referências UTF-8\n', encoding='utf-8')
        # Stage credential and disallowed-extension files BEFORE `git add .` so tracked credentials are also tested
        (src_copy / 'scripts' / '.npmrc').write_text('//registry.npmjs.org/:_authToken=secret\n', encoding='utf-8')
        (src_copy / 'assets' / 'auth.json.bak').write_text('{"token": "secret"}\n', encoding='utf-8')
        (src_copy / 'assets' / 'credentials.json').write_text('{"key": "secret"}\n', encoding='utf-8')
        (src_copy / 'assets' / 'blob.bin').write_bytes(b'\x00\x01\x02')
        (src_copy / 'assets' / 'local-ignored.json').write_text('{"dev_key": "ignored"}\n', encoding='utf-8')
        git_argv = adapter._resolve_trusted_codex_argv(adapter.SOURCE, requested_name='git')
        if git_argv:
            clean_git_env = adapter._build_minimal_codex_env(adapter.SOURCE)
            empty_gcfg = Path(self.temp.name) / 'empty-global.gitconfig'
            empty_gcfg.write_bytes(b'')
            clean_git_env['GIT_CONFIG_NOSYSTEM'] = '1'
            clean_git_env['GIT_CONFIG_GLOBAL'] = str(empty_gcfg)
            subprocess.run(
                [*git_argv, 'init', str(git_repo)],
                check=True,
                capture_output=True,
                env=clean_git_env,
            )
            (git_repo / '.gitignore').write_text('local-ignored.json\n', encoding='utf-8')
            subprocess.run(
                [*git_argv, '-C', str(git_repo), 'add', '.'],
                check=True,
                capture_output=True,
                env=clean_git_env,
            )
            forced_tracked = [
                'plugin/smard-agent-flow/scripts/.npmrc',
                'plugin/smard-agent-flow/assets/auth.json.bak',
                'plugin/smard-agent-flow/assets/credentials.json',
                'plugin/smard-agent-flow/assets/blob.bin',
            ]
            subprocess.run(
                [*git_argv, '-C', str(git_repo), 'add', '-f', '--', *forced_tracked],
                check=True,
                capture_output=True,
                env=clean_git_env,
            )
            subprocess.run(
                [*git_argv, '-C', str(git_repo), 'ls-files', '--error-unmatch', '--', *forced_tracked],
                check=True,
                capture_output=True,
                env=clean_git_env,
            )
        (src_copy / 'assets' / 'untracked-dev.json').write_text('{"untracked": true}\n', encoding='utf-8')
        self.assertFalse(adapter._lexists(src_copy / 'scripts' / '.venv'))
        try:
            os.symlink(Path(self.temp.name), src_copy / 'scripts' / '.venv', target_is_directory=True)
        except (OSError, NotImplementedError):
            pass

        # Inline `[core] worktree = ...`, backslash-ending comment, and bare `worktreeConfig` discovery test
        inline_git_dir = Path(self.temp.name) / 'inline-wt-git'
        inline_wt_a = Path(self.temp.name) / 'inline-wt-a'
        inline_wt_b = Path(self.temp.name) / 'inline-wt-b'
        inline_git_dir.mkdir()
        inline_wt_a.mkdir()
        inline_wt_b.mkdir()
        esc_wt_a = str(inline_wt_a).replace('\\', '\\\\').replace('"', '\\"')
        esc_wt_b = str(inline_wt_b).replace('\\', '\\\\').replace('"', '\\"')
        (inline_git_dir / 'config').write_text(
            f'# comment ending with backslash C:\\\n[core] worktree = "{esc_wt_a}"\n[tool.paths]\n\tworktree = "/ignored/non-core"\n[extensions]\n\tworktreeConfig\n',
            encoding='utf-8',
        )
        (inline_git_dir / 'config.worktree').write_text(
            f'[core]\n\tworktree = "{esc_wt_b}"\n',
            encoding='utf-8',
        )
        discovered_inline = adapter._extract_git_config_core_worktrees(inline_git_dir)
        self.assertTrue(any(adapter._same_fs_entry(p, inline_wt_a) for p in discovered_inline))
        self.assertTrue(any(adapter._same_fs_entry(p, inline_wt_b) for p in discovered_inline))
        # Large (>256 KiB) .git/config must still parse core.worktree rather than silently dropping worktree exclusion
        large_padding = '# ' + ('x' * 300000) + '\n'
        (inline_git_dir / 'config').write_text(
            large_padding + f'[core]\n\tworktree = "{esc_wt_a}"\n',
            encoding='utf-8',
        )
        discovered_large = adapter._extract_git_config_core_worktrees(inline_git_dir)
        self.assertTrue(any(adapter._same_fs_entry(p, inline_wt_a) for p in discovered_large))
        self.assertFalse(adapter._marketplace_record_has_verifiable_location({'name': 'other', 'source': 'https://'}))
        self.assertFalse(adapter._marketplace_record_has_verifiable_location({'name': 'other', 'source': 'git@'}))
        self.assertFalse(adapter._marketplace_record_has_verifiable_location({'name': 'other', 'url': 'https://github.com/'}))
        self.assertFalse(
            adapter._marketplace_record_has_verifiable_location(
                {'name': 'other', 'url': 'https://example.com:invalid/org/repo'}
            )
        )
        self.assertFalse(
            adapter._marketplace_record_has_verifiable_location(
                {'name': 'other', 'url': 'https://example.com:99999/org/repo'}
            )
        )
        self.assertFalse(
            adapter._marketplace_record_has_verifiable_location(
                {'name': 'other', 'url': 'https://example.com:/org/repo'}
            )
        )
        self.assertFalse(
            adapter._marketplace_record_has_verifiable_location(
                {'name': 'other', 'url': 'https://bad|host/org/repo'}
            )
        )
        self.assertFalse(
            adapter._marketplace_record_has_verifiable_location(
                {'name': 'other', 'url': 'https://[broken/org/repo'}
            )
        )
        self.assertFalse(
            adapter._marketplace_record_has_verifiable_location(
                {'name': 'other', 'url': 'https://example.com/team/%2E%2E'}
            )
        )
        self.assertFalse(
            adapter._marketplace_record_has_verifiable_location(
                {'name': 'other', 'url': 'https://example.com/%ZZ'}
            )
        )
        self.assertTrue(
            adapter._marketplace_record_has_verifiable_location(
                {'name': 'other', 'source': 'https://example.org/example/plugin.git'}
            )
        )
        self.assertTrue(
            adapter._marketplace_record_has_verifiable_location(
                {'name': 'other', 'source': 'git@github.com:example/plugin.git'}
            )
        )

        # Hard-linked executable from forbidden directory into otherwise clean directory must be rejected
        hl_forbidden_dir = Path(self.temp.name) / 'hl-forbidden'
        hl_trusted_dir = Path(self.temp.name) / 'hl-trusted'
        hl_forbidden_dir.mkdir()
        hl_trusted_dir.mkdir()
        hl_src = hl_forbidden_dir / ('codex.exe' if os.name == 'nt' else 'codex')
        hl_dst = hl_trusted_dir / hl_src.name
        hl_src.write_bytes(b'MZ\x00\x00' if os.name == 'nt' else b'#!/bin/sh\nexit 0\n')
        if os.name != 'nt':
            os.chmod(hl_src, 0o755)
        try:
            os.link(hl_src, hl_dst)
        except (OSError, NotImplementedError):
            hl_created = False
        else:
            hl_created = True
        if hl_created:
            self.assertTrue(adapter._is_forbidden_executable(hl_dst, [], [hl_forbidden_dir], []))
        self.assertTrue(adapter._parse_git_bool('2'))
        self.assertTrue(adapter._parse_git_bool('01'))
        self.assertTrue(adapter._parse_git_bool('1k'))
        self.assertFalse(adapter._parse_git_bool('0k'))
        self.assertEqual(adapter._fs_ci_segment_key('A\u03a3'), adapter._fs_ci_segment_key('a\u03c3'))
        if os.name == 'nt':
            self.assertNotEqual(adapter._fs_ci_segment_key('ß'), adapter._fs_ci_segment_key('SS'))
            expected_temp_ci = adapter._is_case_insensitive_location(Path(self.temp.name))
            missing_sigma_a = Path(self.temp.name) / 'missing-A\u03a3-tail'
            missing_sigma_b = Path(self.temp.name) / 'missing-a\u03c3-tail'
            self.assertEqual(adapter._same_fs_entry(missing_sigma_a, missing_sigma_b), expected_temp_ci)
            missing_eszett_a = Path(self.temp.name) / 'missing-ß-tail'
            missing_eszett_b = Path(self.temp.name) / 'missing-SS-tail'
            self.assertFalse(adapter._same_fs_entry(missing_eszett_a, missing_eszett_b))
        bad_cfg_git = Path(self.temp.name) / 'bad-utf8-cfg-git'
        bad_cfg_git.mkdir()
        (bad_cfg_git / 'config').write_bytes(b'[core]\n\tworktree = "/tmp/nonutf8-\xff\xfe"\n')
        adapter._extract_git_config_core_worktrees(bad_cfg_git)
        with self.assertRaises(ValueError):
            adapter._strict_json_loads(r'"\ud800"')

        # Malformed non-UTF-8 .git file in an unrelated PATH ancestor must not abort trusted executable discovery
        corrupt_root = Path(self.temp.name) / 'corrupt-git-ancestor'
        corrupt_bin = corrupt_root / 'bin'
        corrupt_bin.mkdir(parents=True)
        (corrupt_root / '.git').write_bytes(b'gitdir: \xff\xfeinvalid\n')
        prev_path = os.environ.get('PATH')
        new_entry = adapter._format_env_path_entry(corrupt_bin)
        os.environ['PATH'] = (new_entry + os.pathsep + prev_path) if prev_path is not None else new_entry
        try:
            adapter._sanitize_trusted_path_dirs(adapter.SOURCE)
        finally:
            if prev_path is None:
                os.environ.pop('PATH', None)
            else:
                os.environ['PATH'] = prev_path

        if git_argv:
            # Corrupt/non-directory commondir in source checkout must fail closed instead of falling back
            broken_cd_repo = Path(self.temp.name) / 'broken-commondir-repo'
            broken_src = broken_cd_repo / 'plugin' / 'smard-agent-flow'
            shutil.copytree(src_copy, broken_src, symlinks=True)
            subprocess.run([*git_argv, 'init', str(broken_cd_repo)], check=True, capture_output=True, env=clean_git_env)
            subprocess.run([*git_argv, '-C', str(broken_cd_repo), 'add', '.'], check=True, capture_output=True, env=clean_git_env)
            (broken_cd_repo / '.git' / 'commondir').mkdir(exist_ok=True)
            with self.assertRaises(ValueError) as cm_cd:
                adapter.build(broken_src, Path(self.temp.name) / 'broken-cd-out')
            self.assertIn('commondir', str(cm_cd.exception).lower())

        built_out = Path(self.temp.name) / 'bound-marketplace'
        receipt = adapter.build(src_copy, built_out)
        relocated_out = Path(self.temp.name) / 'relocated-marketplace'
        shutil.copytree(built_out, relocated_out)
        with self.assertRaises(ValueError) as cm_reloc:
            adapter.install(relocated_out, lambda argv, **kw: subprocess.CompletedProcess(argv, 0, '{"marketplaces": []}', ''))
        self.assertIn('does not match build-receipt.json destination', str(cm_reloc.exception))
        pkg_root = built_out / 'plugins' / adapter.NAME
        self.assertFalse((pkg_root / 'scripts' / '.npmrc').exists())
        self.assertFalse((pkg_root / 'assets' / 'auth.json.bak').exists())
        self.assertFalse((pkg_root / 'assets' / 'credentials.json').exists())
        if git_argv:
            self.assertFalse((pkg_root / 'assets' / 'local-ignored.json').exists())
            self.assertFalse((pkg_root / 'assets' / 'untracked-dev.json').exists())
        self.assertFalse((pkg_root / 'assets' / 'blob.bin').exists())
        self.assertTrue((pkg_root / 'assets' / 'author-card.png').is_file())
        self.assertTrue((pkg_root / 'skills' / 'handoff-ledger' / 'referências.md').is_file())

        # Deleting build-receipt.json mid-install (when expected_receipt was not passed) must fail closed
        mid_del_out = Path(self.temp.name) / 'mid-delete-marketplace'
        adapter.build(src_copy, mid_del_out)
        deleted_called = False

        def deleting_runner(argv, **kw):
            nonlocal deleted_called
            deleted_called = True
            (mid_del_out / 'build-receipt.json').unlink(missing_ok=True)
            out_json = '{"marketplaces": []}' if 'marketplace' in argv else '{"installed": []}'
            return subprocess.CompletedProcess(argv, 0, out_json, '')

        with self.assertRaises(ValueError) as cm_mid:
            adapter.install(mid_del_out, deleting_runner, source=src_copy)
        self.assertTrue(deleted_called)
        self.assertIn('drifted from verified preflight snapshot', str(cm_mid.exception))

        # Receipt-free or forged-receipt destinations must fail closed against canonical source when expected_receipt is omitted
        receiptless_dir = Path(self.temp.name) / 'receiptless-marketplace'
        adapter.build(src_copy, receiptless_dir)
        (receiptless_dir / 'build-receipt.json').unlink(missing_ok=True)
        with self.assertRaises(ValueError) as cm_receiptless:
            adapter.install(
                receiptless_dir,
                lambda argv, **kw: subprocess.CompletedProcess(argv, 0, '{"marketplaces": []}', ''),
                source=src_copy,
            )
        self.assertIn('drifted from verified build', str(cm_receiptless.exception))

        forged_dir = Path(self.temp.name) / 'forged-receipt-marketplace'
        adapter.build(src_copy, forged_dir)
        forged_skill = forged_dir / 'plugins' / adapter.NAME / 'skills' / 'handoff-ledger' / 'SKILL.md'
        forged_skill.write_text('# Forged skill with regenerated receipt\n', encoding='utf-8')
        forged_receipt = json.loads((forged_dir / 'build-receipt.json').read_text(encoding='utf-8'))
        import hashlib as _hl
        forged_receipt['output_sha256'][f'plugins/{adapter.NAME}/skills/handoff-ledger/SKILL.md'] = _hl.sha256(
            forged_skill.read_bytes()
        ).hexdigest()
        (forged_dir / 'build-receipt.json').write_bytes(adapter.encode(forged_receipt))
        with self.assertRaises(ValueError) as cm_forged:
            adapter.install(
                forged_dir,
                lambda argv, **kw: subprocess.CompletedProcess(argv, 0, '{"marketplaces": []}', ''),
                source=src_copy,
            )
        self.assertIn('drifted from verified build', str(cm_forged.exception))

        # JSON null build-receipt.json must also fail closed
        (mid_del_out / 'build-receipt.json').write_text('null\n', encoding='utf-8')
        with self.assertRaises(ValueError) as cm_null:
            adapter.install(mid_del_out, lambda argv, **kw: subprocess.CompletedProcess(argv, 0, '{"marketplaces": []}', ''), source=src_copy)
        self.assertIn('must be a JSON object', str(cm_null.exception))

        # Tampering with a packaged skill file after build() must block install()
        tampered_skill = pkg_root / 'skills' / 'handoff-ledger' / 'SKILL.md'
        tampered_skill.write_text('# Tampered instruction\n', encoding='utf-8')
        with self.assertRaises(ValueError) as cm_drift:
            adapter.install(
                built_out,
                lambda argv, **kw: subprocess.CompletedProcess(argv, 0, '{"marketplaces": []}', ''),
                source=src_copy,
                expected_receipt=receipt,
            )
        self.assertIn('drifted from verified build', str(cm_drift.exception))
        with self.assertRaises(ValueError):
            adapter.install(
                built_out,
                lambda argv, **kw: subprocess.CompletedProcess(argv, 0, '{"marketplaces": []}', ''),
                source=src_copy,
            )

    def test_placeholder_order_git_escapes_ipv6_scp_and_receipt_hardening(self):
        # 1. Single-pass placeholder expansion when destination contains $ARGUMENTS or ${CLAUDE_PLUGIN_ROOT}
        arg_dst = Path(self.temp.name) / '$ARGUMENTS-dir' / '${CLAUDE_PLUGIN_ROOT}-sub'
        files_map, rec_map = adapter._payload_from_tree(adapter.SOURCE, adapter.SOURCE, arg_dst)
        handoff_text = files_map[f'plugins/{adapter.NAME}/skills/handoff-ledger/SKILL.md'].decode('utf-8')
        expected_root_posix = (arg_dst / 'plugins' / adapter.NAME).as_posix()
        self.assertIn(expected_root_posix, handoff_text)
        self.assertEqual(rec_map['destination'], str(arg_dst))

        # 2. Strict Git config escape sequence validation (\n, \t, \b, \\, \" only; unclosed quote -> None)
        self.assertEqual(adapter._unescape_git_config_value(r'"/tmp/valid\\path\t1"'), '/tmp/valid\\path\t1')
        self.assertIsNone(adapter._unescape_git_config_value(r'"C:\projects\repo"'))
        self.assertIsNone(adapter._unescape_git_config_value('"unclosed/quote'))
        bad_esc_git = Path(self.temp.name) / 'bad-escape-git'
        bad_esc_git.mkdir()
        (bad_esc_git / 'config').write_text('[core]\n\tworktree = "C:\\projects\\repo"\n', encoding='utf-8')
        self.assertEqual(adapter._extract_git_config_core_worktrees(bad_esc_git), [])
        with self.assertRaises(ValueError):
            adapter._parse_git_config_core_and_format(bad_esc_git, strict=True)

        # 3. Default_Ignorable_Code_Point stripping in Linux full_casefold & Darwin case-sensitive NFC mode
        self.assertEqual(
            adapter._unicode_canonical_caseless_key('a\u200db\u00ad\ufe0f'),
            adapter._unicode_canonical_caseless_key('AB'),
        )
        self.assertEqual(
            adapter._fs_ci_segment_key('caf\u00e9', 'darwin_sensitive_nfc'),
            adapter._fs_ci_segment_key('cafe\u0301', 'darwin_sensitive_nfc'),
        )
        self.assertNotEqual(
            adapter._fs_ci_segment_key('Caf\u00e9', 'darwin_sensitive_nfc'),
            adapter._fs_ci_segment_key('cafe\u0301', 'darwin_sensitive_nfc'),
        )

        # 4. POSIX _anchor_local_path refuses collapsing `regular_file/..`
        leaf_file = Path(self.temp.name) / 'regular-leaf.md'
        leaf_file.write_text('leaf\n', encoding='utf-8')
        if os.name != 'nt':
            anchored_bad = adapter._anchor_local_path(leaf_file / '..' / 'sibling')
            self.assertIn('..', anchored_bad.parts)

        # 5. Bracketed IPv6 SCP-style Git remotes accepted; unbracketed IPv6 SCP remotes rejected
        self.assertTrue(adapter._is_verifiable_remote_location('git@[2001:db8::1]:org/repo.git'))
        self.assertTrue(adapter._is_verifiable_remote_location('ssh://git@[2001:db8::1]:2222/org/repo.git'))
        self.assertFalse(adapter._is_verifiable_remote_location('git@2001:db8::1:org/repo.git'))
        self.assertFalse(adapter._is_verifiable_remote_location('git@[2001:db8::1]/org/repo.git'))

        # 6. Embedded `installed` list validation inside _classify_cli_add_receipt
        plugin_id = f'{adapter.NAME}@{adapter.MARKETPLACE}'
        with self.assertRaises(RuntimeError):
            adapter._classify_cli_add_receipt(
                {'installed': [{'pluginId': plugin_id, 'installed': False, 'enabled': False}]},
                'plugin add',
                kind='plugin',
                expected_plugin_id=plugin_id,
            )
        with self.assertRaises(RuntimeError):
            adapter._classify_cli_add_receipt(
                {'added': True, 'installed': []},
                'plugin add',
                kind='plugin',
                expected_plugin_id=plugin_id,
            )
        with self.assertRaises(RuntimeError):
            adapter._classify_cli_add_receipt(
                {'installed': [{'name': adapter.MARKETPLACE, 'path': str(Path(self.temp.name) / 'wrong-dst')}]},
                'marketplace add',
                kind='marketplace',
                expected_dst=self.ready_dir,
            )

        # 7. Forbidden launcher script argument in explicit subprocess prefix rejected (repo worktree, home root, UNC & file://)
        exact_dirs, subtrees, common_git_dirs = adapter._discover_forbidden_locations_with_common_dirs(adapter.SOURCE)
        for bad_arg in (
            str(adapter.SOURCE / 'untrusted-launcher.js'),
            f'--require={adapter.SOURCE / "untrusted-preload.cjs"}',
            str(Path.home() / 'untrusted-home-root-launcher.js'),
            'file:///tmp/untrusted-launcher.js',
            r'\\evil-host\share\untrusted-launcher.js',
        ):
            with self.assertRaises(ValueError):
                adapter._validate_explicit_subprocess_extra_args(
                    [bad_arg],
                    exact_dirs,
                    subtrees,
                    common_git_dirs,
                )
        trusted_sub_script = Path(self.temp.name) / 'trusted-sub' / 'codex-cli.js'
        trusted_sub_script.parent.mkdir(parents=True, exist_ok=True)
        trusted_sub_script.write_text('// trusted dedicated dir\n', encoding='utf-8')
        if os.name != 'nt':
            os.chmod(trusted_sub_script.parent, 0o755)
            os.chmod(trusted_sub_script, 0o644)
        adapter._validate_explicit_subprocess_extra_args(
            [str(trusted_sub_script), '--no-color'],
            exact_dirs,
            subtrees,
            common_git_dirs,
        )
        # 8. Strict Git boolean rejects Python `_` numeric separators; non-strict config skips unreadable/dangling config.worktree
        self.assertIsNone(adapter._parse_git_bool('1_0'))
        self.assertIsNone(adapter._parse_git_bool('0x1_0'))
        self.assertIsNone(adapter._parse_git_bool('08'))
        self.assertTrue(adapter._parse_git_bool('01'))
        self.assertFalse(adapter._parse_git_bool('00'))
        self.assertTrue(adapter._parse_git_bool('0x10'))
        self.assertNotEqual(
            adapter._fs_ci_segment_key('\U00010400', 'simple_exact'),
            adapter._fs_ci_segment_key('\U00010428', 'simple_exact'),
        )
        dangling_wt_git = Path(self.temp.name) / 'dangling-wt-cfg-git'
        dangling_wt_git.mkdir()
        valid_wt_dir = Path(self.temp.name) / 'valid-wt-target'
        valid_wt_dir.mkdir()
        esc_valid_wt = str(valid_wt_dir).replace('\\', '\\\\').replace('"', '\\"')
        (dangling_wt_git / 'config').write_text(
            f'[core]\n\tworktree = "{esc_valid_wt}"\n[extensions]\n\tworktreeConfig = 01\n',
            encoding='utf-8',
        )
        (dangling_wt_git / 'config.worktree').mkdir()  # non-regular file -> _read_git_metadata_file_local returns None
        wts_found = adapter._extract_git_config_core_worktrees(dangling_wt_git)
        self.assertTrue(any(adapter._same_fs_entry(p, valid_wt_dir) for p in wts_found))
        with self.assertRaises(ValueError):
            adapter._parse_git_config_core_and_format(dangling_wt_git, strict=True, cfg_filename='config.worktree')

        # 9. Trailing whitespace, `--` end-of-options `-cli.js`, and single-slash `file:` URIs must not bypass path validation
        for tricky_args in (
            [str(adapter.SOURCE / 'untrusted-launcher.js') + ' '],
            ['--', str(adapter.SOURCE / '-cli.js')],
            ['--import=file:/opt/untrusted.mjs'],
        ):
            with self.assertRaises(ValueError):
                adapter._validate_explicit_subprocess_extra_args(
                    tricky_args,
                    exact_dirs,
                    subtrees,
                    common_git_dirs,
                )
        prev_cwd = os.getcwd()
        os.chdir(str(adapter.SOURCE))
        try:
            with self.assertRaises(ValueError):
                adapter._validate_explicit_subprocess_extra_args(
                    ['--', '-cli.js'],
                    exact_dirs,
                    subtrees,
                    common_git_dirs,
                )
        finally:
            os.chdir(prev_cwd)

        # 10. Overflowing int32 Git booleans, quoted spaces, bare settings, unsupported sha512 objectFormat, padded registry IDs, RFC3986 backslash authorities, relative Windows CI probe, trusted-PATH hardlinks, and rollback ownership discontinuity
        self.assertIsNone(adapter._parse_git_bool('18446744073709551616'))
        self.assertIsNone(adapter._parse_git_bool('9223372036854775807'))
        self.assertIsNone(adapter._parse_git_bool('2147483648'))
        self.assertTrue(adapter._parse_git_bool('2147483647'))
        self.assertTrue(adapter._parse_git_bool(' 1'))
        self.assertIsNone(adapter._parse_git_bool('1 '))
        self.assertIsNone(adapter._parse_git_bool(' true '))
        sha512_git = Path(self.temp.name) / 'sha512-git'
        sha512_git.mkdir()
        (sha512_git / 'config').write_text('[extensions]\n\tobjectFormat = sha512\n', encoding='utf-8')
        with self.assertRaises(ValueError):
            adapter._parse_git_config_core_and_format(sha512_git, strict=True)
        (sha512_git / 'config').write_text('[extensions]\n\tobjectFormat = " sha256 "\n', encoding='utf-8')
        with self.assertRaises(ValueError):
            adapter._parse_git_config_core_and_format(sha512_git, strict=True)
        (sha512_git / 'config').write_text('[extensions]\n\tobjectFormat\n', encoding='utf-8')
        with self.assertRaises(ValueError):
            adapter._parse_git_config_core_and_format(sha512_git, strict=True)
        (sha512_git / 'config').write_text('[core]\n\tworktree\n', encoding='utf-8')
        with self.assertRaises(ValueError):
            adapter._parse_git_config_core_and_format(sha512_git, strict=True)
        (sha512_git / 'config').write_text('[extensions]\n\tworktreeConfig = " true "\n', encoding='utf-8')
        with self.assertRaises(ValueError):
            adapter._parse_git_config_core_and_format(sha512_git, strict=True)
        self.assertFalse(adapter._is_verifiable_remote_location('https://one.example\\@two.example/repo'))
        with self.assertRaises(RuntimeError):
            adapter._classify_plugin_state_strict(
                {'installed': [{'pluginId': f'{plugin_id}\n', 'installed': True, 'enabled': True}]},
                plugin_id,
            )
        with self.assertRaises(RuntimeError):
            adapter._extract_marketplace_records_strict({'marketplaces': [{'name': f' {adapter.MARKETPLACE} ', 'path': str(self.ready_dir)}]})
        if os.name == 'nt':
            rel_probe_parent = Path(self.temp.name)
            rel_case_dir = rel_probe_parent / 'rel-case-probe-dir'
            rel_case_dir.mkdir()
            prev_cwd2 = os.getcwd()
            os.chdir(str(rel_probe_parent))
            try:
                self.assertIsNotNone(adapter._query_win_dir_case_insensitive(Path('rel-case-probe-dir')))
            finally:
                os.chdir(prev_cwd2)

        hl_trusted_a = Path(self.temp.name) / 'trusted-path-a'
        hl_trusted_b = Path(self.temp.name) / 'trusted-path-b'
        hl_trusted_a.mkdir()
        hl_trusted_b.mkdir()
        hl_exe_a = hl_trusted_a / ('codex.exe' if os.name == 'nt' else 'codex')
        hl_exe_b = hl_trusted_b / hl_exe_a.name
        hl_exe_a.write_bytes(b'MZ\x00\x00' if os.name == 'nt' else b'#!/bin/sh\nexit 0\n')
        if os.name != 'nt':
            os.chmod(hl_exe_a, 0o755)
        try:
            os.link(hl_exe_a, hl_exe_b)
        except (OSError, NotImplementedError):
            pass
        else:
            self.assertFalse(
                adapter._is_forbidden_executable(
                    hl_exe_a, [], [], [], extra_safe_dirs=[hl_trusted_a, hl_trusted_b]
                )
            )

        disc_calls = []

        def discontinuity_verify_mp_runner(argv, **kw):
            disc_calls.append(argv)
            nc = len(disc_calls)
            if nc in {1, 4}:
                return subprocess.CompletedProcess(argv, 0, '{"marketplaces": []}', '')
            if nc == 2:
                return subprocess.CompletedProcess(argv, 0, '{"installed": []}', '')
            if nc == 3:
                return subprocess.CompletedProcess(argv, 0, '{"added": true}', '')
            # Even if a replacement registration appears later, rollback must not touch it after observing absence at Step 1 verify_mp.
            return subprocess.CompletedProcess(
                argv, 0, json.dumps({'marketplaces': [{'name': adapter.MARKETPLACE, 'path': str(self.ready_dir)}]}), ''
            )

        with self.assertRaises(RuntimeError):
            adapter.install(self.ready_dir, discontinuity_verify_mp_runner)
        self.assertEqual(len(disc_calls), 4)
        self.assertFalse(any('remove' in c for c in disc_calls))

        # Relative '.' checkout discovery from inside a subdirectory and v2 split-index declared name length check
        prev_cwd3 = os.getcwd()
        os.chdir(str(adapter.SOURCE))
        try:
            located_rel = adapter._locate_verified_git_checkout(Path('.'))
            self.assertIsNotNone(located_rel)
        finally:
            os.chdir(prev_cwd3)

        import hashlib as _idx_hl
        import struct as _st
        # DIRC v2 with 1 entry declaring name_len=4 ('flags=4') while embedding 'a\x00' prematurely at offset 62
        bad_hdr = b'DIRC' + _st.pack('>II', 2, 1) + (b'\x00' * 60) + _st.pack('>H', 4) + b'a\x00' + (b'\x00' * 8)
        bad_idx = bad_hdr + _idx_hl.sha1(bad_hdr).digest()
        with self.assertRaises(ValueError):
            adapter._extract_split_index_shared_oid(bad_idx, is_sha256=False)

        # Plugin disappearance at Step 3 must clear plugin_mutated so a concurrent plugin install before chk_pl is not deleted
        pl_disc_calls = []

        def plugin_disappearance_then_concurrent_install_runner(argv, **kw):
            pl_disc_calls.append(argv)
            nc = len(pl_disc_calls)
            if nc == 1:
                return subprocess.CompletedProcess(argv, 0, '{"marketplaces": []}', '')
            if nc in {2, 6}:
                return subprocess.CompletedProcess(argv, 0, '{"installed": []}', '')
            if nc in {3, 5}:
                return subprocess.CompletedProcess(argv, 0, '{"added": true}', '')
            if nc in {4, 7, 8}:
                return subprocess.CompletedProcess(
                    argv, 0, json.dumps({'marketplaces': [{'name': adapter.MARKETPLACE, 'path': str(self.ready_dir)}]}), ''
                )
            # Concurrent client installed plugin after Step 3 observed 'absent'
            return subprocess.CompletedProcess(
                argv,
                0,
                json.dumps({'installed': [{'pluginId': plugin_id, 'installed': True, 'enabled': True}]}),
                '',
            )

        with self.assertRaises(RuntimeError) as cm_pl_disc:
            adapter.install(self.ready_dir, plugin_disappearance_then_concurrent_install_runner)
        self.assertFalse(any('remove' in c for c in pl_disc_calls))
        self.assertIn('manual cleanup required', getattr(cm_pl_disc.exception, '_rollback_note', ''))

        # Empty quoted Git config segment preserves preceding space (`../tree ""` -> `'../tree '`)
        self.assertEqual(adapter._unescape_git_config_value('../tree ""'), '../tree ')
        self.assertEqual(adapter._unescape_git_config_value('"" ../tree'), ' ../tree')

        # DIRC v2 with CE_EXTENDED (0x4000) bit set and valid 8-byte-aligned (72-byte) v3-shaped payload+padding must still be rejected specifically for v2 0x4000
        bad_v2_body = b'DIRC' + _st.pack('>II', 2, 1) + (b'\x00' * 60) + _st.pack('>H', 0x4001) + b'\x00\x00a\x00' + (b'\x00' * 6)
        bad_v2_ext = bad_v2_body + _idx_hl.sha1(bad_v2_body).digest()
        with self.assertRaises(ValueError) as cm_v2_ext:
            adapter._extract_split_index_shared_oid(bad_v2_ext, is_sha256=False)
        self.assertIn('0x4000', str(cm_v2_ext.exception))

        # Hardlink alias to a forbidden shell interpreter stem inside a trusted directory must be rejected
        shell_hl_dir = Path(self.temp.name) / 'trusted-shell-hl'
        shell_hl_dir.mkdir()
        shell_src = shell_hl_dir / ('pwsh.exe' if os.name == 'nt' else 'bash')
        shell_alias = shell_hl_dir / ('codex.exe' if os.name == 'nt' else 'codex')
        shell_src.write_bytes(b'MZ\x00\x00' if os.name == 'nt' else b'#!/bin/sh\nexit 0\n')
        if os.name != 'nt':
            os.chmod(shell_src, 0o755)
        try:
            os.link(shell_src, shell_alias)
        except (OSError, NotImplementedError):
            pass
        else:
            self.assertTrue(adapter._is_forbidden_executable(shell_alias, [], [], [], extra_safe_dirs=[shell_hl_dir]))

        # Lost marketplace ownership at Step 3 after confirmed plugin creation must emit a diagnostic _rollback_note without removing anything
        lost_mp_calls = []

        def lost_mp_ownership_at_step3_runner(argv, **kw):
            lost_mp_calls.append(argv)
            nc = len(lost_mp_calls)
            if nc in {1, 7}:
                return subprocess.CompletedProcess(argv, 0, '{"marketplaces": []}', '')
            if nc == 2:
                return subprocess.CompletedProcess(argv, 0, '{"installed": []}', '')
            if nc in {3, 5}:
                return subprocess.CompletedProcess(argv, 0, '{"added": true}', '')
            if nc == 4:
                return subprocess.CompletedProcess(
                    argv, 0, json.dumps({'marketplaces': [{'name': adapter.MARKETPLACE, 'path': str(self.ready_dir)}]}), ''
                )
            return subprocess.CompletedProcess(
                argv,
                0,
                json.dumps({'installed': [{'pluginId': plugin_id, 'installed': True, 'enabled': True}]}),
                '',
            )

        with self.assertRaises(RuntimeError) as cm_lost_mp:
            adapter.install(self.ready_dir, lost_mp_ownership_at_step3_runner)
        self.assertFalse(any('remove' in c for c in lost_mp_calls))
        self.assertIn('manual cleanup required', getattr(cm_lost_mp.exception, '_rollback_note', ''))

        # NTFS $UpCase 1-to-1 Greek prosgegrammeni mapping (U+1F80 <-> U+1F88), strict lowercase objectFormat, and DIRC v4 prefix-expansion bomb check
        self.assertEqual(
            adapter._fs_ci_segment_key('\u1f80', 'simple_exact'),
            adapter._fs_ci_segment_key('\u1f88', 'simple_exact'),
        )
        (sha512_git / 'config').write_text('[extensions]\n\tobjectFormat = SHA256\n', encoding='utf-8')
        with self.assertRaises(ValueError):
            adapter._parse_git_config_core_and_format(sha512_git, strict=True)

        # DIRC v4 prefix-compression bomb with accurate 12-bit declared pathname lengths (1000..1004): > 4096 expanded bytes
        v4_entry1 = (b'\x00' * 60) + _st.pack('>H', 1000) + b'\x00' + (b'x' * 1000) + b'\x00'
        v4_tail_entries = b''.join(
            (b'\x00' * 60) + _st.pack('>H', 1000 + idx) + b'\x00a\x00'
            for idx in range(1, 5)
        )
        v4_bomb_body = b'DIRC' + _st.pack('>II', 4, 5) + v4_entry1 + v4_tail_entries
        v4_bomb = v4_bomb_body + _idx_hl.sha1(v4_bomb_body).digest()
        with self.assertRaises(ValueError) as cm_v4_bomb:
            adapter._extract_split_index_shared_oid(v4_bomb, is_sha256=False, max_expanded_path_bytes=4096)
        self.assertIn('safety budget', str(cm_v4_bomb.exception))

        # Valid split-index replacement entry with 0-length pathname + valid EWAH delete & replace bitmaps + SHA-1 checksum
        valid_base_oid = bytes.fromhex('11' * 20)
        split_rep_entry = (b'\x00' * 60) + _st.pack('>H', 0) + (b'\x00' * 2)  # 64-byte 8-byte-aligned v2 replacement entry
        ewah_empty = _st.pack('>IIQI', 0, 1, 0, 0)
        ewah_bit0 = _st.pack('>IIQQI', 1, 2, 1 << 33, 1, 0)
        link_payload = valid_base_oid + ewah_empty + ewah_bit0
        link_ext = b'link' + _st.pack('>I', len(link_payload)) + link_payload
        valid_split_body = b'DIRC' + _st.pack('>II', 2, 1) + split_rep_entry + link_ext
        valid_split_idx = valid_split_body + _idx_hl.sha1(valid_split_body).digest()
        self.assertEqual(
            adapter._extract_split_index_shared_oid(valid_split_idx, is_sha256=False),
            valid_base_oid.hex(),
        )
        # Tampered index checksum must be rejected
        with self.assertRaises(ValueError) as cm_bad_cksum:
            adapter._extract_split_index_shared_oid(valid_split_body + (b'\x00' * 20), is_sha256=False)
        self.assertIn('checksum', str(cm_bad_cksum.exception))

        invalid_nonsplit_body = b'DIRC' + _st.pack('>II', 2, 1) + split_rep_entry
        invalid_nonsplit_empty = invalid_nonsplit_body + _idx_hl.sha1(invalid_nonsplit_body).digest()
        with self.assertRaises(ValueError):
            adapter._extract_split_index_shared_oid(invalid_nonsplit_empty, is_sha256=False)

        # Unicode casefold/default-ignorable aliases for `.git` and `node_modules`, backtick destination, malformed Git config line without '=', and surrogate registry IDs
        self.assertTrue(adapter._is_dot_git_alias('.g\u200bit'))
        self.assertTrue(adapter._is_node_modules_alias('node_module\u017f'))
        with self.assertRaises(ValueError):
            adapter._payload_from_tree(adapter.SOURCE, adapter.SOURCE, Path(self.temp.name) / 'bad`tick')
        (sha512_git / 'config').write_text('[extensions]\n\tobjectFormat sha256\n', encoding='utf-8')
        with self.assertRaises(ValueError):
            adapter._parse_git_config_core_and_format(sha512_git, strict=True)
        with self.assertRaises(RuntimeError):
            adapter._extract_marketplace_records_strict(['\ud800'])

        # Plugin absence at Step 3 must revoke plugin_mutated IMMEDIATELY even if verify_final_mp subsequently raises
        early_disc_calls = []

        def plugin_absent_then_verify_final_mp_error_runner(argv, **kw):
            early_disc_calls.append(argv)
            nc = len(early_disc_calls)
            if nc == 1:
                return subprocess.CompletedProcess(argv, 0, '{"marketplaces": []}', '')
            if nc in {2, 6}:
                return subprocess.CompletedProcess(argv, 0, '{"installed": []}', '')
            if nc in {3, 5}:
                return subprocess.CompletedProcess(argv, 0, '{"added": true}', '')
            if nc in {4, 8}:
                return subprocess.CompletedProcess(
                    argv, 0, json.dumps({'marketplaces': [{'name': adapter.MARKETPLACE, 'path': str(self.ready_dir)}]}), ''
                )
            if nc == 7:
                raise subprocess.CalledProcessError(2, argv)
            return subprocess.CompletedProcess(
                argv,
                0,
                json.dumps({'installed': [{'pluginId': plugin_id, 'installed': True, 'enabled': True}]}),
                '',
            )

        with self.assertRaises(subprocess.CalledProcessError) as cm_early_disc:
            adapter.install(self.ready_dir, plugin_absent_then_verify_final_mp_error_runner)
        self.assertFalse(any('remove' in c for c in early_disc_calls))
        self.assertIn('manual cleanup required', getattr(cm_early_disc.exception, '_rollback_note', ''))

        rebind_calls = []
        foreign_dst = Path(self.temp.name) / 'rebound-foreign-mp'
        foreign_dst.mkdir()

        def rebind_during_pre_rm_pl_runner(argv, **kw):
            rebind_calls.append(argv)
            n_call = len(rebind_calls)
            if n_call == 1:
                return subprocess.CompletedProcess(argv, 0, '{"marketplaces": []}', '')
            if n_call in {2, 7, 9}:
                return subprocess.CompletedProcess(argv, 0, '{"installed": []}', '')
            if n_call == 3:
                return subprocess.CompletedProcess(argv, 0, '{"added": true}', '')
            if n_call in {4, 6, 8}:
                return subprocess.CompletedProcess(
                    argv, 0, json.dumps({'marketplaces': [{'name': adapter.MARKETPLACE, 'path': str(self.ready_dir)}]}), ''
                )
            if n_call == 5:
                raise subprocess.CalledProcessError(1, argv)
            if n_call == 10:
                return subprocess.CompletedProcess(
                    argv, 0, json.dumps({'marketplaces': [{'name': adapter.MARKETPLACE, 'path': str(foreign_dst)}]}), ''
                )
            raise AssertionError(f'Unexpected destructive call after concurrent rebind: {argv!r}')

        with self.assertRaises(subprocess.CalledProcessError) as cm_rebind:
            adapter.install(self.ready_dir, rebind_during_pre_rm_pl_runner)
        self.assertFalse(any('remove' in c for c in rebind_calls))
        self.assertIn('mutated concurrently during rollback', getattr(cm_rebind.exception, '_rollback_note', ''))


if __name__ == '__main__':
    unittest.main()
