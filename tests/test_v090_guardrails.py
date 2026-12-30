"""
Regression tests for PR v090-01 environment, Git, scope-profile, and CI guardrails.

Purpose:
  Verify .gitattributes LF policy, six .smard-guardrails.json scope_profiles with
  inviolable floors, Git/Node environment sanitization and protocol.ext.allow=never,
  UTF-8 no-BOM enforcement on code/config/.sdd files, baseline specs/drafts/
  quarantine, pre-push empty-stdin handling, and monotonic effort floor plus
  content-addressed provider-agnostic verdict caching in dual_reviewer.py.

Architectural Boundary:
  Offline stdlib unittest suite resolving modules relative to __file__ with zero
  network access, zero external paths, and isolated tempfile repositories.

Invariants:
  - Every module-level binding is immutable (Final, tuple, or loaded module).
  - Every function and test method stays within 50 effective executable AST lines.
  - Zero private model slugs or personal paths appear anywhere in this file.
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Final
from unittest import mock

_REPO_ROOT: Final[Path] = Path(__file__).resolve().parent.parent
_SCRIPTS_DIR: Final[Path] = _REPO_ROOT / "scripts"
_EXPECTED_PROFILES: Final[tuple[str, ...]] = (
    "localized-fix",
    "express",
    "mvp",
    "refactor",
    "security-patch",
    "feature",
)
_FLOOR_KEYS: Final[tuple[str, ...]] = (
    "secrets_scan",
    "gitleaks_required",
    "law14_liveness_floor",
    "require_human_ratification",
)


def _load_script(name: str, filename: str) -> Any:
    """Load a repository script module by path without relying on cwd imports."""
    path = _SCRIPTS_DIR / filename
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load {str(path)}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


_CG: Final[Any] = _load_script("check_guardrails", "check_guardrails.py")
_DR: Final[Any] = _load_script("dual_reviewer", "dual_reviewer.py")


class TestV090EnvAndCiGuardrails(unittest.TestCase):
    """Verify PR v090-01 invariants across config, scripts, hooks, and workflow."""

    def test_gitattributes_enforces_lf_and_binary_rules(self) -> None:
        """Confirm .gitattributes normalizes code/specs to LF and marks binaries."""
        raw = (_REPO_ROOT / ".gitattributes").read_text(encoding="utf-8")
        self.assertIn("* text=auto eol=lf", raw)
        for ext in ("*.py", "*.sdd", "*.md", "*.json", "*.yaml", "*.yml"):
            self.assertIn(f"{ext} text eol=lf", raw)
        self.assertIn("*.png binary", raw)
        self.assertIn("*.cmd text eol=crlf", raw)

    def test_guardrails_config_dual_slug_and_scope_profiles(self) -> None:
        """Confirm dual-slug identity and six scope_profiles preserve inviolable floors."""
        cfg = json.loads((_REPO_ROOT / ".smard-guardrails.json").read_text(encoding="utf-8"))
        slugs = cfg["repository_identity"]["allowed_remote_slugs"]
        self.assertIn("github.com/mardemsean/smard-agent-flow-git", slugs)
        self.assertIn("github.com/mardemsean/smaf", slugs)
        profiles = cfg["scope_profiles"]
        self.assertEqual(set(profiles.keys()), set(_EXPECTED_PROFILES))
        for name in _EXPECTED_PROFILES:
            for floor_key in _FLOOR_KEYS:
                self.assertIs(profiles[name][floor_key], True, f"{name}.{floor_key}")
        serialized = json.dumps(cfg).lower()
        for forbidden in ("ssh-keygen", "allowed_promoters.pub", '"r13"'):
            self.assertNotIn(forbidden, serialized)

    def test_workflow_triggers_all_pull_requests(self) -> None:
        """Ensure CI workflow triggers on pull_request without narrow branch exclusion."""
        wf = (_REPO_ROOT / ".github" / "workflows" / "pr-deterministic-gate.yml").read_text(encoding="utf-8")
        self.assertIn("pull_request:", wf)
        self.assertNotIn('branches: ["main", "feat/v0.7.0-idd-deterministic-gates-templates"]', wf)
        self.assertIn("origin/${GH_BASE_REF}:scripts/check_guardrails.py", wf)

    def test_trusted_env_scrubs_git_ssh_and_node_overrides(self) -> None:
        """Strip GIT_CONFIG_*, SSH_ASKPASS*, GIT_SSH_COMMAND, and NODE_OPTIONS."""
        dirty = {
            "GIT_CONFIG": "bad",
            "GIT_CONFIG_COUNT": "1",
            "GIT_CONFIG_KEY_0": "core.sshCommand",
            "GIT_CONFIG_GLOBAL": "bad",
            "GIT_EXTERNAL_DIFF": "evil",
            "SSH_ASKPASS": "evil",
            "SSH_ASKPASS_REQUIRE": "force",
            "GIT_SSH_COMMAND": "evil",
            "GIT_ASKPASS": "evil",
            "NODE_OPTIONS": "--require evil.js",
        }
        with mock.patch.dict(os.environ, dirty, clear=False):
            clean = _CG.trusted_subproc_env(_REPO_ROOT)
        for key in dirty:
            self.assertNotIn(key, clean)

    def test_git_invokes_protocol_ext_allow_never(self) -> None:
        """Confirm _git passes -c protocol.ext.allow=never on every Git invocation."""
        captured: list[list[str]] = []

        def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
            captured.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, b"", b"")

        with mock.patch.object(_CG.subprocess, "run", side_effect=fake_run):
            _CG._git(_REPO_ROOT, ["status"])
        self.assertEqual(len(captured), 1)
        idx = captured[0].index("protocol.ext.allow=never")
        self.assertEqual(captured[0][idx - 1], "-c")

    def test_no_bom_covers_sdd_and_code_extensions(self) -> None:
        """Ensure _NO_BOM_EXTS is immutable and includes .sdd and core code extensions."""
        self.assertIsInstance(_CG._NO_BOM_EXTS, frozenset)
        for ext in (".sdd", ".py", ".js", ".ts", ".rs", ".json", ".yaml", ".md"):
            self.assertIn(ext, _CG._NO_BOM_EXTS)

    def test_draft_quarantine_and_3a_receipt_gate(self) -> None:
        """Reject *-DRAFT.* outside specs/drafts/ and enforce 3A receipt schema/sidecar."""
        errs: list[str] = []
        _CG._check_draft_quarantine_entry("docs/FEATURE-DRAFT.md", b"# draft\n", errs)
        _CG._check_draft_quarantine_entry("specs/foo-DRAFT.sdd", b"Spec Foo\n", errs)
        self.assertEqual(len(errs), 2)
        self.assertTrue(all("quarantined" in msg for msg in errs))
        ok_draft: list[str] = []
        _CG._check_draft_quarantine_entry("specs/drafts/FEATURE-DRAFT.md", b"# draft\n", ok_draft)
        self.assertEqual(ok_draft, [])
        no_rcpt: list[str] = []
        _CG._check_draft_quarantine_entry("specs/auth.md", b"# promoted without receipt\n", no_rcpt)
        self.assertEqual(len(no_rcpt), 1)
        self.assertIn("3A ratification receipt", no_rcpt[0])
        sidecar_ok: list[str] = []
        _CG._check_draft_quarantine_entry("specs/auth.md", b"# auth\n", sidecar_ok, {"specs/auth.receipt.json"})
        self.assertEqual(sidecar_ok, [])
        valid_rcpt = json.dumps(
            {
                "draft_sha256": "a" * 64,
                "promoted_sha256": "b" * 64,
                "nonce": "n-001",
                "promoted_at_utc": "2026-12-30T03:00:00Z",
                "mode": "local-window",
                "prev_receipt_sha256": None,
            }
        ).encode("utf-8")
        rcpt_ok: list[str] = []
        _CG._check_draft_quarantine_entry("specs/auth.receipt.json", valid_rcpt, rcpt_ok)
        self.assertEqual(rcpt_ok, [])
        bad_rcpt = json.dumps({"draft_sha256": "short", "mode": "bad"}).encode("utf-8")
        rcpt_err: list[str] = []
        _CG._check_draft_quarantine_entry("specs/auth.receipt.json", bad_rcpt, rcpt_err)
        self.assertEqual(len(rcpt_err), 1)
        self.assertIn("draft_sha256", rcpt_err[0])

    def test_pre_push_empty_stdin_fails_closed_without_degrading(self) -> None:
        """Verify run_git_hook.py fails closed on empty pre-push stdin and allows delete-only."""
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            subprocess.run(["git", "init", "-q", str(repo)], check=True)
            rt = repo / ".git" / "smard-hooks" / "runtime"
            rt.mkdir(parents=True)
            for name in ("run_git_hook.py", "check_guardrails.py"):
                (rt / name).write_bytes((_SCRIPTS_DIR / name).read_bytes())
            (repo / ".smard-guardrails.json").write_text(
                json.dumps(
                    {
                        "schema_version": "0.7.0",
                        "repository_identity": {"allowed_remote_slugs": [], "forbid_network_remotes": False},
                    }
                ),
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(repo), "add", ".smard-guardrails.json"], check=True)
            subprocess.run(
                [
                    "git", "-C", str(repo),
                    "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                    "commit", "-q", "-m", "init",
                ],
                check=True,
            )
            empty_proc = subprocess.run(
                [sys.executable, "-I", "-B", str(rt / "run_git_hook.py"), "--repo-root", str(repo), "pre-push", "origin", ""],
                input=b"",
                capture_output=True,
                check=False,
            )
            empty_err = empty_proc.stderr.decode("utf-8", "replace")
            self.assertEqual(empty_proc.returncode, 1, empty_err)
            self.assertIn("BLOCKED (fail-closed)", empty_err)
            self.assertIn("empty or truncated ref stream", empty_err)
            del_line = f"refs/heads/tmp {'0' * 40} refs/heads/tmp {'a' * 40}\n".encode("ascii")
            del_proc = subprocess.run(
                [sys.executable, "-I", "-B", str(rt / "run_git_hook.py"), "--repo-root", str(repo), "pre-push", "origin", ""],
                input=del_line,
                capture_output=True,
                check=False,
            )
            self.assertEqual(del_proc.returncode, 0, del_proc.stderr.decode("utf-8", "replace"))

    def test_dual_reviewer_monotonic_effort_floor(self) -> None:
        """Reject explicit reasoning efforts weaker than the configured monotonic floor."""
        self.assertEqual(_DR._enforce_monotonic_effort_floor("max", "high"), "max")
        self.assertEqual(_DR._enforce_monotonic_effort_floor("", "max"), "max")
        with self.assertRaisesRegex(ValueError, "Monotonic effort floor"):
            _DR._enforce_monotonic_effort_floor("low", "max")
        with self.assertRaisesRegex(ValueError, "Monotonic effort floor"):
            _DR._enforce_monotonic_effort_floor("medium", "high")

    def test_dual_reviewer_provider_agnostic_cache_key(self) -> None:
        """Produce identical cache keys across providers/models when agnostic mode is on."""
        sevs = {"P0", "P1", "P2"}
        k1 = _DR._compute_batch_cache_key("prov-a", "model-1", "max", "code", "diff", sevs, provider_agnostic=True)
        k2 = _DR._compute_batch_cache_key("prov-b", "model-2", "max", "code", "diff", sevs, provider_agnostic=True)
        k3 = _DR._compute_batch_cache_key("prov-a", "model-1", "high", "code", "diff", sevs, provider_agnostic=True)
        k4 = _DR._compute_batch_cache_key("prov-a", "model-1", "max", "code", "diff", sevs, provider_agnostic=False)
        k5 = _DR._compute_batch_cache_key("prov-b", "model-2", "max", "code", "diff", sevs, provider_agnostic=False)
        self.assertEqual(k1, k2)
        self.assertNotEqual(k1, k3)
        self.assertNotEqual(k4, k5)


if __name__ == "__main__":
    unittest.main()
