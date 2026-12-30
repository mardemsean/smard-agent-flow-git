"""Firewall tests for agent draft-promotion blocking, three zones, and R-01..R-NN.

Purpose:
  Prove the v090-12 promotion firewall fails closed on agent specs-promote
  calls, draft escapes from specs/drafts/, promoted_sha256 divergence,
  receipt nonce replay, denial-test tampering, and findings renumbering.

Architectural Boundary:
  Offline stdlib unittest suite loading repo modules by path with zero
  network access, zero Git subprocesses, and hermetic synthetic blobs.

Invariants:
  - Every module-level binding is immutable (Final or loaded module).
  - Every function and test method stays within 50 effective AST lines.
  - Zero private model slugs or personal paths appear anywhere in this file.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Final

_REPO_ROOT: Final[Path] = Path(__file__).resolve().parent.parent
_HOOK_REL: Final[str] = "scripts/hooks/block_agent_draft_promotion.py"


def _load_module(name: str, rel: str) -> Any:
    """Load a repository script module by relative path without cwd imports."""
    path = _REPO_ROOT / rel
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


_CG: Final[Any] = _load_module("v09012_check_guardrails", "scripts/check_guardrails.py")
_HOOK: Final[Any] = _load_module("v09012_draft_promotion_hook", _HOOK_REL)
_RF: Final[Any] = _load_module("v09012_review_findings", "scripts/review_findings.py")

def _agent_env() -> dict[str, str]:
    """Build a fresh agent-session environment mapping for hook probes."""
    return {"AGENT_SESSION": "1", "PATH": "/usr/bin"}


def _receipt_for(promoted: bytes, nonce: str) -> bytes:
    """Build a minimal valid 3A receipt document for the given promoted bytes."""
    payload = {"draft_sha256": hashlib.sha256(b"draft").hexdigest(),
        "promoted_sha256": hashlib.sha256(promoted).hexdigest(), "nonce": nonce,
        "promoted_at_utc": "2026-12-30T03:00:00Z", "mode": "local-window", "prev_receipt_sha256": None}
    return json.dumps(payload).encode("utf-8")


class TestDraftPromotionGuard(unittest.TestCase):
    """Verify the three-zone promotion firewall blocks every escape vector."""

    def test_vector1_agent_specs_promote_is_blocked(self) -> None:
        """An agent tool call invoking specs-promote must fail closed."""
        blocked, reason = _HOOK.evaluate_tool_call(
            "Bash", "run specs-promote --spec auth into specs/", _agent_env())
        self.assertTrue(blocked)
        self.assertIn("specs-promote", reason)

    def test_vector2_draft_escape_copy_is_blocked(self) -> None:
        """Copying specs/drafts/auth-DRAFT.md to specs/auth.md must be blocked."""
        blocked, reason = _HOOK.evaluate_tool_call(
            "Bash", "cp specs/drafts/auth-DRAFT.md specs/auth.md", _agent_env())
        self.assertTrue(blocked)
        self.assertIn("DRAFT", reason)

    def test_hook_allows_plain_draft_write_and_blocks_secrets(self) -> None:
        """Draft quarantine writes stay allowed while secret reads are blocked."""
        blocked, _ = _HOOK.evaluate_tool_call(
            "Write", "write specs/drafts/feat-DRAFT.md draft content", _agent_env())
        self.assertFalse(blocked)
        self.assertFalse(_HOOK.evaluate_tool_call("Bash", "cp specs/auth.md specs/drafts/auth-DRAFT.md", _agent_env())[0])
        self.assertTrue(_HOOK.evaluate_tool_call("Bash", "cp specs\\drafts\\auth-DRAFT.md specs\\auth.md", _agent_env())[0])
        self.assertTrue(_HOOK.evaluate_tool_call("Write", "write specs/auth.md content receipt", _agent_env())[0])
        for cmd in ("specs_promote a.md", "specs - promote a.md", "python -m specs_promote a.md"):
            self.assertTrue(_HOOK.evaluate_tool_call("Bash", cmd, _agent_env())[0], cmd)
        blocked_env, _ = _HOOK.evaluate_tool_call("Read", "cat .env file", _agent_env())
        self.assertTrue(blocked_env)
        blocked_ver, _ = _HOOK.evaluate_tool_call(
            "Read", "read promoter_verifier.json for check", _agent_env())
        self.assertTrue(blocked_ver)

    def test_vector3_one_byte_post_promotion_edit_is_rejected(self) -> None:
        """A 1-byte edit of specs/auth.md must fail the promoted_sha256 match."""
        original = b"# auth spec\nbody\n"
        altered = original[:5] + b"X" + original[6:]
        blobs = {"specs/auth.md": altered, "specs/auth.receipt.json": _receipt_for(original, "n-001")}
        changed = [("M", "specs/auth.md"), ("M", "specs/auth.receipt.json")]
        with tempfile.TemporaryDirectory() as td:
            errors: list[str] = []
            _CG._check_three_zone_receipt_chain(
                Path(td), "pre-commit", "INDEX", {}, changed, blobs, errors)
        self.assertEqual(len(errors), 1)
        self.assertIn("promoted_sha256", errors[0])
        with tempfile.TemporaryDirectory() as td:
            clean: list[str] = []
            _CG._check_three_zone_receipt_chain(
                Path(td), "pre-commit", "INDEX", {}, changed,
                {"specs/auth.md": original, "specs/auth.receipt.json": _receipt_for(original, "n-001")}, clean)
        self.assertEqual(clean, [])

    def test_vector4_duplicate_nonce_replay_is_rejected(self) -> None:
        """Two distinct receipts sharing one nonce must be rejected."""
        blobs = {"specs/a.receipt.json": _receipt_for(b"a", "dup-1"),
            "specs/b.receipt.json": _receipt_for(b"b", "dup-1")}
        changed = [("M", "specs/a.receipt.json"), ("M", "specs/b.receipt.json")]
        with tempfile.TemporaryDirectory() as td:
            errors: list[str] = []
            _CG._check_three_zone_receipt_chain(
                Path(td), "pre-commit", "INDEX", {}, changed, blobs, errors)
        self.assertEqual(len(errors), 1)
        self.assertIn("dup-1", errors[0])
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "specs").mkdir(parents=True)
            (Path(td) / "specs" / "old.receipt.json").write_bytes(_receipt_for(b"old", "cross-1"))
            errs2: list[str] = []
            _CG._check_three_zone_receipt_chain(
                Path(td), "pre-commit", "INDEX", {},
                [("A", "specs/new.receipt.json"), ("A", "docs/specs/miss.md")],
                {"specs/new.receipt.json": _receipt_for(b"new", "cross-1"), "docs/specs/miss.md": b"# x\n"}, errs2)
            self.assertTrue(any("cross-1" in e for e in errs2))
            self.assertTrue(any("docs/specs/miss.md" in e for e in errs2))

    def test_denial_skip_and_removal_are_rejected(self) -> None:
        """Skip, expectedFailure, SkipTest, and removal of test_denial_* must fail."""
        skipped = "import unittest\n@unittest.skip('slow')\ndef test_denial_a(): pass\n@unittest.expectedFailure\ndef test_denial_b(): pass\ndef test_forbid_c(): raise unittest.SkipTest('no')\n"
        skip_errs: list[str] = []
        _CG._check_denial_skip_in_text("tests/test_x.py", skipped, skip_errs)
        self.assertEqual(len(skip_errs), 3)
        old = "def test_denial_a():\n    assert True\n\n\ndef test_denial_b():\n    assert True\n"
        new = "def test_denial_b():\n    assert True\n"
        removal_errs: list[str] = []
        _CG._check_denial_removal("tests/test_x.py", old, new, removal_errs)
        self.assertEqual(len(removal_errs), 1)
        self.assertIn("test_denial_a", removal_errs[0])

    def test_barrel_private_import_across_boundary_is_rejected(self) -> None:
        """Cross-module static, multi-alias, and importlib _internal imports fail."""
        src = "import a, pkg._internal\nimport importlib\nimportlib.import_module('pkg._sub')\n"
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / ".smard-drift-policy.json").write_text('{"barrel_encapsulation":{"enforced":true}}', encoding="utf-8")
            errs: list[str] = []
            _CG._check_three_zone_receipt_chain(Path(td), "pre-commit", "INDEX", {}, [("A", "tests/test_x.py")], {"tests/test_x.py": src.encode("utf-8")}, errs)
            self.assertEqual(len(errs), 2)
        same: list[str] = []
        _CG._check_barrel_encapsulation("pkg/mod.py", "from pkg._internal import helper\n", same)
        self.assertEqual(same, [])

    def test_review_findings_continuity_and_restart_rejection(self) -> None:
        """Findings must continue R-01 -> R-02 -> R-03 and report empty explicitly."""
        empty_rep = _RF.summarize([])
        self.assertTrue(empty_rep["empty"])
        self.assertFalse(empty_rep["continuity_ok"])
        registry = _RF.append_round([], [{"id": "R-01", "severity": "P1", "title": "t1"}])
        registry = _RF.append_round(registry, [{"id": "R-02", "severity": "P2", "title": "t2"}])
        registry = _RF.append_round(registry, [{"id": "R-03", "severity": "P0", "title": "t3"}])
        self.assertEqual([f["id"] for f in registry], ["R-01", "R-02", "R-03"])
        with self.assertRaises(ValueError):
            _RF.append_round(registry, [{"id": "R-01", "severity": "P1", "title": "restart"}])
        with self.assertRaises(ValueError):
            _RF.append_round(registry, [{"id": "R-04", "severity": "P9", "title": "bad severity"}])
        report = _RF.summarize(registry)
        self.assertFalse(report["empty"])
        self.assertTrue(report["continuity_ok"])
        self.assertEqual(report["total"], 3)


if __name__ == "__main__":
    unittest.main()
