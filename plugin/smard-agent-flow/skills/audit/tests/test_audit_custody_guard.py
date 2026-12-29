#!/usr/bin/env python3
"""Unit tests for audit_custody_guard.py PreToolUse path guard and dirty-tree SHA-256 snapshot."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

SCRIPT_DIR = Path(__file__).resolve().parent.parent / 'scripts'
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import audit_custody_guard as guard


class AuditCustodyGuardTest(unittest.TestCase):
    """Verify deterministic fail-closed custody enforcement and snapshot parity."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix='smaf_audit_guard_')
        self.tmp = Path(self._tmp.name)
        self.allowed = self.tmp / 'deliverables'
        self.allowed.mkdir()
        self.repo = self.tmp / 'repo'
        self.repo.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _ev(self, tool: str, args: dict, *, agent: str = 'SMard-Documentary-Custody-Auditor') -> dict[str, str]:
        return guard.evaluate_pre_tool_use({'agent_type': agent, 'toolCall': {'name': tool, 'args': args}})

    def test_01_file_size_and_latency_budget(self) -> None:
        loc = len((SCRIPT_DIR / 'audit_custody_guard.py').read_text(encoding='utf-8').splitlines())
        self.assertLessEqual(loc, 200, f'audit_custody_guard.py exceeded 200 LOC ({loc})')
        payload = {
            'agent_type': 'SMard-Documentary-Custody-Auditor',
            'toolCall': {'name': 'run_command', 'args': {'CommandLine': 'git status --porcelain 2>&1'}},
        }
        start = time.perf_counter()
        for _ in range(100):
            guard.evaluate_pre_tool_use(payload)
        avg_ms = ((time.perf_counter() - start) * 1000.0) / 100.0
        self.assertLess(avg_ms, 5.0, f'Average evaluation exceeded 5 ms ({avg_ms:.3f} ms)')

    def test_02_non_auditor_agent_passes_through(self) -> None:
        verdict = self._ev('edit_file', {'Path': str(self.repo / 'a.py')}, agent='SMard-TDD-Implementer')
        self.assertEqual(verdict['decision'], 'allow')

    def test_03_edit_tools_always_denied_for_auditor(self) -> None:
        for tool in ('edit_file', 'Edit', 'MultiEdit', 'NotebookEdit'):
            verdict = self._ev(tool, {'Path': str(self.allowed / 'report.md')})
            self.assertEqual(verdict['decision'], 'deny', msg=f'{tool} must be denied')

    def test_04_write_allowed_only_for_md_in_scratch_or_deliverables(self) -> None:
        with patch.dict(os.environ, {'SMARD_AUDIT_DELIVERABLES_DIR': str(self.allowed)}):
            self.assertEqual(self._ev('write_file', {'Path': str(self.allowed / 'audit.md')})['decision'], 'allow')
            self.assertEqual(self._ev('write_file', {'Path': str(self.allowed / 'audit.txt')})['decision'], 'deny')
            self.assertEqual(self._ev('write_file', {'Path': str(self.repo / 'README.md')})['decision'], 'deny')
            self.assertEqual(self._ev('write_file', {'Path': str(self.allowed / '..' / 'repo' / 'x.md')})['decision'], 'deny')

        scratch_report = Path.home() / '.gemini' / 'antigravity' / 'brain' / 'test-cid' / 'scratch' / 'audit.md'
        self.assertEqual(self._ev('write_file', {'Path': str(scratch_report)})['decision'], 'allow')
        non_scratch = Path.home() / '.gemini' / 'antigravity' / 'brain' / 'test-cid' / 'not-scratch.md'
        self.assertEqual(self._ev('write_file', {'Path': str(non_scratch)})['decision'], 'deny')

    def test_05_symlink_target_denied(self) -> None:
        link = self.allowed / 'link_dir'
        created = False
        try:
            os.symlink(self.repo, link, target_is_directory=True)
            created = True
        except OSError:
            if os.name == 'nt':
                res = subprocess.run(['cmd.exe', '/d', '/c', 'mklink', '/J', str(link), str(self.repo)], capture_output=True)
                created = res.returncode == 0
        if not created:
            self.skipTest('symlink/junction creation unavailable')
        with patch.dict(os.environ, {'SMARD_AUDIT_DELIVERABLES_DIR': str(self.allowed)}):
            self.assertEqual(self._ev('write_file', {'Path': str(link / 'evil.md')})['decision'], 'deny')

    def test_06_mutating_shell_verbs_denied_and_readonly_allowed(self) -> None:
        denied_cmds = [
            'Set-Content foo.md "x"',
            'echo hi > out.md',
            'Out-File -FilePath a.md',
            'Remove-Item README.md',
            'git commit -m "oops"',
            'git reset --hard HEAD',
            'sed -i s/a/b/ file.md',
            "python -c \"open('x','w').write('y')\"",
            'find . -name "*.tmp" -delete',
        ]
        for cmd in denied_cmds:
            self.assertEqual(self._ev('run_command', {'CommandLine': cmd})['decision'], 'deny', msg=cmd)
        allowed_cmds = [
            'git status --porcelain 2>&1',
            'Get-FileHash -Algorithm SHA256 README.md',
            'python -I -B -c "import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],\'rb\').read()).hexdigest())" README.md',
            'npm run check:references 2>/dev/null',
        ]
        for cmd in allowed_cmds:
            self.assertEqual(self._ev('run_command', {'CommandLine': cmd})['decision'], 'allow', msg=cmd)

    def test_07_dirty_tree_snapshot_detects_silent_overwrite(self) -> None:
        subprocess.run(['git', '-C', str(self.repo), 'init'], check=True, capture_output=True)
        subprocess.run(['git', '-C', str(self.repo), 'config', 'user.email', 'test@example.invalid'], check=True)
        subprocess.run(['git', '-C', str(self.repo), 'config', 'user.name', 'Test'], check=True)
        tracked = self.repo / 'tracked.md'
        tracked.write_text('v1\n', encoding='utf-8')
        subprocess.run(['git', '-C', str(self.repo), 'add', 'tracked.md'], check=True)
        subprocess.run(['git', '-C', str(self.repo), 'commit', '-m', 'init'], check=True, capture_output=True)

        # Create already-dirty M and ?? files
        tracked.write_text('dirty-1\n', encoding='utf-8')
        untracked = self.repo / 'draft.md'
        untracked.write_text('untracked-1\n', encoding='utf-8')

        before = guard.capture_repo_snapshot(self.repo)
        self.assertEqual(guard.compare_snapshots(before, guard.capture_repo_snapshot(self.repo)), [])

        # Silently overwrite both M and ?? while git status --porcelain text stays identical
        tracked.write_text('dirty-2\n', encoding='utf-8')
        untracked.write_text('untracked-2\n', encoding='utf-8')
        after = guard.capture_repo_snapshot(self.repo)
        self.assertEqual(before['status_sha256'], after['status_sha256'])
        diffs = guard.compare_snapshots(before, after)
        self.assertTrue(any('tracked.md' in d for d in diffs), msg=diffs)
        self.assertTrue(any('draft.md' in d for d in diffs), msg=diffs)

        snap_file = self.allowed / 'before.json'
        snap_file.write_text(json.dumps(before), encoding='utf-8')
        proc = subprocess.run(
            [sys.executable, '-I', '-B', str(SCRIPT_DIR / 'audit_custody_guard.py'), '--snapshot', str(self.repo), '--compare', str(snap_file)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 1)


if __name__ == '__main__':
    unittest.main(verbosity=2)
