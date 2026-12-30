"""
Unit tests for smaf_specs.py, specs_quarantine.py, resolve.py, and indexer.py.

Purpose:
  Validate bijective draft quarantine mapping, Win32 atomic replace retry logic,
  smaf_specs CLI dispatch (quarantine-check and Wave 3 slots), glob bracket/brace
  expansion with authority precedence, and indexer ARTIFACTS/ALIASES tables plus
  specs/drafts/ indexing barrier.

Architectural Boundary:
  Offline stdlib unittest suite using tempfile repositories exclusively, zero
  external paths, zero network calls, and zero mutations to the checkout.

Invariants:
  - Every module-level binding is immutable (Final, tuple, or loaded module).
  - Every test method stays within 50 effective executable AST lines.
  - Passes F6-a, F6-b, and F6-c self-compliance checks.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Final
from unittest import mock

_REPO_ROOT: Final[Path] = Path(__file__).resolve().parent.parent
_SG_DIR: Final[Path] = _REPO_ROOT / "spec_governor"


def _load_mod(name: str, filename: str) -> Any:
    """Load a spec_governor module safely by file path under isolated mode."""
    target = _SG_DIR / filename
    spec = importlib.util.spec_from_file_location(name, target)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load {str(target)}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


_Q: Final[Any] = _load_mod("spec_governor.specs_quarantine", "specs_quarantine.py")
_CLI: Final[Any] = _load_mod("spec_governor.smaf_specs", "smaf_specs.py")
_IDX: Final[Any] = _load_mod("spec_governor.indexer", "indexer.py")
_RES: Final[Any] = _load_mod("spec_governor.resolve", "resolve.py")


class TestSpecsQuarantineAndGovernor(unittest.TestCase):
    """Verify PR v090-10 quarantine, dispatcher, glob precedence, and indexer."""

    def test_bijective_draft_and_promoted_mapping(self) -> None:
        """Confirm draft_to_promoted_path and promoted_to_draft_path invert cleanly."""
        draft = "specs/drafts/payments-api-DRAFT.sdd"
        promoted = _Q.draft_to_promoted_path(draft)
        self.assertEqual(promoted, "specs/payments-api.sdd")
        self.assertEqual(_Q.promoted_to_draft_path(promoted), draft)
        with self.assertRaises(ValueError):
            _Q.draft_to_promoted_path("specs/payments-api-DRAFT.sdd")
        with self.assertRaises(ValueError):
            _Q.promoted_to_draft_path("specs/payments-api.receipt.json")

    def test_atomic_replace_win32_retries_transient_permission_error(self) -> None:
        """Retry os.replace on PermissionError and succeed once the lock clears."""
        with tempfile.TemporaryDirectory() as td:
            src, dst = Path(td) / "src.tmp", Path(td) / "dst.md"
            src.write_text("new", encoding="utf-8")
            dst.write_text("old", encoding="utf-8")
            calls = {"n": 0}

            def flaky_replace(a: Path, b: Path) -> None:
                calls["n"] += 1
                if calls["n"] < 2:
                    raise PermissionError("sharing violation")
                dst.write_text(src.read_text(encoding="utf-8"), encoding="utf-8")

            with mock.patch.object(_Q.os, "replace", side_effect=flaky_replace):
                _Q.atomic_replace_win32(src, dst, max_attempts=3, base_delay=0.0)
            self.assertEqual(calls["n"], 2)
            self.assertEqual(dst.read_text(encoding="utf-8"), "new")

    def test_quarantine_wall_and_cli_dispatch(self) -> None:
        """Block unquarantined drafts and unreceipted specs; verify all 7 specs-* commands wired."""
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            (repo / "specs" / "drafts").mkdir(parents=True)
            (repo / "specs" / "drafts" / "ok-DRAFT.md").write_text("# draft\n", encoding="utf-8")
            res_ok = _Q.check_quarantine_wall(repo)
            self.assertTrue(res_ok["ok"])
            auth_bytes = b"# promoted\n"
            (repo / "specs" / "auth.md").write_bytes(auth_bytes)
            (repo / "specs" / "bad-DRAFT.sdd").write_text("Spec Bad\n", encoding="utf-8")
            code_bad, payload_bad = _CLI.dispatch_command("quarantine-check", repo)
            self.assertEqual((code_bad, len(payload_bad["errors"])), (1, 2))
            bad_prev = {"draft_sha256": "a" * 64, "promoted_sha256": hashlib.sha256(auth_bytes).hexdigest(), "nonce": "n-0", "promoted_at_utc": "2026-12-30T03:00:00Z", "mode": "local-window", "prev_receipt_sha256": "not-a-hash"}
            self.assertFalse(_Q.validate_receipt_3a(json.dumps(bad_prev).encode("utf-8"))[0])
            rcpt = {**bad_prev, "nonce": "n-1", "prev_receipt_sha256": None}
            (repo / "specs" / "bad-DRAFT.sdd").unlink()
            (repo / "specs" / "auth.receipt.json").write_text(json.dumps(rcpt), encoding="utf-8")
            self.assertTrue(_Q.check_quarantine_wall(repo, ["specs/auth.md"])["ok"])
            bad_sha = subprocess.run([sys.executable, "-I", "-B", str(_SG_DIR / "smaf_specs.py"), "quarantine-check", "--repo-root", str(repo), "specs/auth.md"], capture_output=True, check=False)
            self.assertEqual(bad_sha.returncode, 0, bad_sha.stdout.decode("utf-8"))
            (repo / "specs" / "auth.md").write_bytes(b"# tampered\n")
            self.assertFalse(_Q.check_quarantine_wall(repo, ["specs/auth.md"])["ok"])
            bad_cli = subprocess.run([sys.executable, "-I", "-B", str(_SG_DIR / "smaf_specs.py"), "quarantine-check", "--repo-root", str(repo), "../escape"], capture_output=True, check=False)
            self.assertEqual((bad_cli.returncode, json.loads(bad_cli.stdout.decode("utf-8"))["code"]), (2, "CLI_INPUT_ERROR"))
        proc = subprocess.run([sys.executable, "-I", "-B", str(_SG_DIR / "smaf_specs.py"), "specs-help", "--json"], capture_output=True, check=False)
        payload = json.loads(proc.stdout.decode("utf-8"))
        self.assertEqual((proc.returncode, payload["ok"], payload["parity"]["ok"], len(payload["commands"])), (0, True, True, 7))

    def test_resolve_glob_classes_braces_and_precedence(self) -> None:
        """Support [abc], [a-z], [!x], {a,b}, trailing '/', and authority precedence."""
        self.assertTrue(_RES._match_posix_glob("src/api/v1.py", "src/{api,core}/v[0-9].py"))
        self.assertFalse(_RES._match_posix_glob("src/api/va.py", "src/{api,core}/v[!a].py"))
        self.assertTrue(_RES._match_posix_glob("src/api/deep/mod.py", "src/api/"))
        grants = {
            "Depends on": ["src/**"], "Owns": ["src/api/**"],
            "Can modify": ["src/api/public.py"], "Forbids": ["src/api/secret.py"],
        }
        self.assertEqual(_RES.resolve_authority_precedence(grants, "src/api/secret.py"), "Forbids")
        self.assertEqual(_RES.resolve_authority_precedence(grants, "src/api/public.py"), "Can modify")
        self.assertEqual(_RES.resolve_authority_precedence(grants, "src/api/app.py"), "Owns")
        self.assertEqual(_RES.resolve_authority_precedence(grants, "src/lib/util.py"), "Depends on")

    def test_indexer_draft_barrier_artifacts_aliases_and_applies_when(self) -> None:
        """Exclude specs/drafts/ while populating ARTIFACTS, ALIASES, and applies_when."""
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            for sub in ("docs/decisions", "specs/drafts", ".smaf"):
                (repo / sub).mkdir(parents=True)
            adr_txt = '---\nstatus: accepted\napplies_when: ["windows", "ci"]\n---\n# ADR-001 Demo\n## Decision\nUse LF.\n'
            (repo / "docs/decisions/ADR-001-demo.md").write_text(adr_txt, encoding="utf-8")
            (repo / "specs/drafts/hidden-DRAFT.md").write_text("# draft\n", encoding="utf-8")
            (repo / "specs/evil-DRAFT.md").write_text("# evil\n", encoding="utf-8")
            (repo / "specs/active.md").write_text("# active\n", encoding="utf-8")
            uid_map = {"aliases": {"old-auth": "spec:specs/active.md"}}
            (repo / ".smaf/stable-uids.json").write_text(json.dumps(uid_map), encoding="utf-8")
            info = _IDX.build_index(repo_root=repo)
            self.assertEqual((info["artifacts"], info["aliases"]), (2, 1))
            con = sqlite3.connect(repo / info["db"])
            try:
                paths = [r[0] for r in con.execute("SELECT path FROM ARTIFACTS").fetchall()]
                self.assertIn("specs/active.md", paths)
                self.assertFalse(any("drafts" in p for p in paths))
                self.assertEqual(con.execute("SELECT canonical_uid FROM ALIASES WHERE alias='old-auth'").fetchone()[0], "spec:specs/active.md")
                aw = con.execute("SELECT applies_when FROM ADRS WHERE id='ADR-001'").fetchone()[0]
                self.assertEqual(json.loads(aw), ["windows", "ci"])
            finally:
                con.close()


if __name__ == "__main__":
    unittest.main()
