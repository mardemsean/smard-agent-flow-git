"""
Unit tests for Wave 3 specs-grill and specs-doctor modules.

Purpose:
  Verify positive and negative behaviors for axis ordering, commercial-neutral
  SVG validation, and all six read-only doctor checks across isolated temp repos.
Architectural Boundary:
  Uses Python stdlib unittest over ephemeral temp directories; zero repo writes.
Invariants:
  - Every seeded .sdd and receipt uses pure LF bytes and distinct stems.
  - Every module-level binding is immutable (Final or constant string).
"""

from __future__ import annotations

import hashlib, io, json, os, sys, tempfile, unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Final
from unittest import mock

_REPO_ROOT: Final[str] = str(Path(__file__).resolve().parents[1])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from spec_governor import specs_doctor, specs_grill

VALID_SDD: Final[str] = (
    "Spec: API Contract\nPurpose:\n  - Validate request payloads and errors.\n"
    "Owns:\n  - ./api.md\nMust:\n  - Reject malformed requests deterministically.\n"
    "Must not:\n  - Leak credentials in error responses.\n"
    "Done when:\n  - Invalid payloads return exit 1 and valid payloads pass.\n"
)


def _write_receipt(target: Path, mode: str = "local-window", nonce: str | None = None) -> Path:
    """Write a valid 3A receipt sidecar with a unique nonce per file path."""
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    unique_nonce = nonce or hashlib.sha256(str(target).encode("utf-8")).hexdigest()[:16]
    rcpt = target.with_suffix(".receipt.json")
    payload = {"draft_sha256": digest, "promoted_sha256": digest, "nonce": unique_nonce,
               "promoted_at_utc": "2026-12-30T04:00:00Z", "mode": mode, "prev_receipt_sha256": None}
    rcpt.write_bytes((json.dumps(payload) + "\n").encode("utf-8"))
    return rcpt


def _seed_healthy_repo(root: Path) -> tuple[Path, Path]:
    """Create a healthy minimal repo with distinct promoted stems and LF bytes."""
    drafts, docs_specs = root / "specs" / "drafts", root / "docs" / "specs"
    drafts.mkdir(parents=True); docs_specs.mkdir(parents=True)
    (drafts / "pending-DRAFT.md").write_bytes(b"# Pending Draft\n")
    (root / "specs" / ".gitkeep").write_bytes(b"")
    (docs_specs / ".gitkeep").write_bytes(b"")
    promoted, sdd, ds_doc = root / "specs" / "api.md", root / "specs" / "contract.sdd", docs_specs / "mod.specs-api.md"
    promoted.write_bytes(b"# Promoted API\nSee [contract](./contract.sdd).\n"); _write_receipt(promoted)
    sdd.write_bytes(VALID_SDD.encode("utf-8")); _write_receipt(sdd)
    ds_doc.write_bytes(b"# Module Spec\n"); _write_receipt(ds_doc)
    return promoted, ds_doc


def _capture_run(fn, root: Path, argv: list[str]) -> tuple[int, str]:
    """Capture stdout emitted by a runner function and return (rc, text)."""
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = fn(root, argv)
    return rc, buf.getvalue()


class TestSpecsGrill(unittest.TestCase):
    """Positive and negative tests for spec_governor.specs_grill."""

    def test_plan_orders_platform_first_with_seven_options_per_axis(self) -> None:
        """Verify platform axis comes first with >= 7 unchecked options per axis."""
        with tempfile.TemporaryDirectory() as td:
            rc, out = _capture_run(specs_grill.run_grill, Path(td), ["--roles", "specs-api,specs-policy", "--json"])
            self.assertEqual(rc, 0)
            data = json.loads(out)
            self.assertTrue(data["ok"])
            self.assertEqual(data["preselected_count"], 0)
            self.assertEqual([a["axis_id"] for a in data["axes"]], ["platform-and-language", "specs-api", "specs-policy"])
            for axis in data["axes"]:
                self.assertGreaterEqual(len(axis["options"]), 7)
                self.assertTrue(all(opt["checked"] is False for opt in axis["options"]))

    def test_visual_svg_generation_and_validation(self) -> None:
        """Verify generated SVG is < 40 KB, >= 20px, commercial-product, script-free."""
        with tempfile.TemporaryDirectory() as td:
            svg_file = Path(td) / "board.svg"
            rc, out = _capture_run(specs_grill.run_grill, Path(td), ["--visual-svg", "--title", "Payments API", "--out", str(svg_file)])
            self.assertEqual(rc, 0); self.assertTrue(json.loads(out)["ok"])
            raw = svg_file.read_bytes(); self.assertLess(len(raw), 40 * 1024)
            ok, errs = specs_grill.validate_svg_board(raw); self.assertTrue(ok, errs)
            self.assertIn('data-smaf-audience="commercial-product"', raw.decode("utf-8"))
            self.assertNotIn(b"<script", raw.lower())

    def test_rejects_bad_role_and_invalid_svg_mutations(self) -> None:
        """Verify unknown roles exit 1 and unsafe/neon/small SVG fails validation."""
        with tempfile.TemporaryDirectory() as td:
            rc, out = _capture_run(specs_grill.run_grill, Path(td), ["--roles", "specs-nonexistent"])
            self.assertEqual(rc, 1)
            self.assertEqual(json.loads(out)["code"], "UNKNOWN_ROLE")
        bad_svg = b'<svg xmlns="http://www.w3.org/2000/svg"><foreignObject/><text onmouseover="x()" style="font-size:10px" font-size=\'8\' fill="#00f5ff">x</text></svg>'
        ok, errs = specs_grill.validate_svg_board(bad_svg)
        self.assertFalse(ok)
        for code in ("SVG_SCRIPT_FORBIDDEN", "SVG_AUDIENCE_MISSING", "SVG_NEON_FORBIDDEN", "SVG_FONT_TOO_SMALL"):
            self.assertIn(code, " ".join(errs))
        for bad_uri in (b'javascript:alert(1)', b'data:text/html,<x>'):
            self.assertFalse(specs_grill.validate_svg_board(b'<svg xmlns="http://www.w3.org/2000/svg" data-smaf-audience="commercial-product">' + bad_uri + b'</svg>')[0])
        with tempfile.TemporaryDirectory() as td:
            rc, out = _capture_run(specs_grill.run_grill, Path(td), ["--visual-svg", "--out", "../escape.svg"])
            self.assertEqual(rc, 1); self.assertEqual(json.loads(out)["code"], "PATH_ESCAPE")
            rc2, out2 = _capture_run(specs_grill.run_grill, Path(td), ["--out", str(Path(td).parent / "abs_escape.json")])
            self.assertEqual(rc2, 1); self.assertEqual(json.loads(out2)["code"], "PATH_ESCAPE")


class TestSpecsDoctor(unittest.TestCase):
    """Positive and negative tests for spec_governor.specs_doctor."""

    def _run_doctor_clean_env(self, root: Path) -> tuple[int, dict]:
        """Run doctor with risky env vars stripped for deterministic assertions."""
        clean_env = {k: v for k, v in os.environ.items() if not k.upper().startswith(("GIT_CONFIG", "SSH_ASKPASS")) and k.upper() != "NODE_OPTIONS"}
        with mock.patch.dict(os.environ, clean_env, clear=True):
            rc, out = _capture_run(specs_doctor.run_doctor, root, ["--json"])
        return rc, json.loads(out)

    def test_healthy_repo_returns_zero(self) -> None:
        """Verify a clean repository with valid receipts returns exit 0."""
        with tempfile.TemporaryDirectory() as td:
            _seed_healthy_repo(Path(td))
            rc, rep = self._run_doctor_clean_env(Path(td))
            self.assertEqual(rc, 0, json.dumps(rep))
            self.assertEqual(rep["failed_codes"], [])

    def test_draft_outside_quarantine_fails(self) -> None:
        """Verify misplaced *-DRAFT.* outside specs/drafts/ fails doctor."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _seed_healthy_repo(root)
            (root / "specs" / "rogue-DRAFT.md").write_bytes(b"# Escaped\n")
            rc, rep = self._run_doctor_clean_env(root)
            self.assertEqual(rc, 1)
            self.assertIn("QUARANTINE_OR_RECEIPT_FAIL", rep["failed_codes"])

    def test_tampered_3a_receipt_in_specs_and_docs_specs_fails(self) -> None:
        """Verify 1-byte tampering in specs/ or docs/specs/ fails SHA-256 check."""
        for idx in (0, 1):
            with tempfile.TemporaryDirectory() as td:
                root = Path(td)
                pair = _seed_healthy_repo(root)
                pair[idx].write_bytes(pair[idx].read_bytes() + b"!")
                rc, rep = self._run_doctor_clean_env(root)
                self.assertEqual(rc, 1)
                self.assertIn("QUARANTINE_OR_RECEIPT_FAIL", rep["failed_codes"])

    def test_broken_link_invalid_sdd_orphan_and_env_fail(self) -> None:
        """Verify broken links, bad SDD, orphan receipt, and risky env vars fail."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            promoted, _ = _seed_healthy_repo(root)
            promoted.write_bytes(b"# Broken\nSee [missing](./nope.md).\n")
            _write_receipt(promoted)
            rc, rep = self._run_doctor_clean_env(root)
            self.assertEqual(rc, 1)
            self.assertIn("DOCS_LINK_BROKEN", rep["failed_codes"])
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _seed_healthy_repo(root)
            bad_sdd = root / "specs" / "bad.sdd"
            bad_sdd.write_bytes(b"BadHeader: oops\n")
            _write_receipt(bad_sdd)
            (root / "specs" / "ghost.receipt.json").write_bytes(b"{}\n")
            with mock.patch.dict(os.environ, {"GIT_EXTERNAL_DIFF": "sec1", "GIT_SSH": "sec2", "GIT_ASKPASS": "sec3", "NODE_OPTIONS": "--inspect"}):
                rc, out = _capture_run(specs_doctor.run_doctor, root, ["--json"])
            rep = json.loads(out)
            self.assertEqual(rc, 1)
            for code in ("SDD_INVALID", "ORPHAN_DETECTED", "ENV_HYGIENE_RISK"):
                self.assertIn(code, rep["failed_codes"])
            for secret in ("sec1", "sec2", "sec3"):
                self.assertNotIn(secret, out)

    def test_docs_specs_missing_receipt_nonce_replay_and_specs_dir_escape(self) -> None:
        """Verify missing docs/specs receipt, cross-dir nonce replay, and --specs-dir escape fail."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td); _seed_healthy_repo(root)
            (root / "docs" / "specs" / "sneaky.md").write_bytes(b"# Unreceipted\n")
            rc, rep = self._run_doctor_clean_env(root)
            self.assertEqual(rc, 1); self.assertIn("QUARANTINE_OR_RECEIPT_FAIL", rep["failed_codes"])
        with tempfile.TemporaryDirectory() as td:
            root = Path(td); promoted, ds_doc = _seed_healthy_repo(root)
            _write_receipt(promoted, nonce="replayed0001"); _write_receipt(ds_doc, nonce="replayed0001")
            rc, rep = self._run_doctor_clean_env(root)
            self.assertEqual(rc, 1); self.assertIn("NONCE_REPLAY", json.dumps(rep))
        with tempfile.TemporaryDirectory() as td:
            root = Path(td); _seed_healthy_repo(root)
            rc, out = _capture_run(specs_doctor.run_doctor, root, ["--json", "--specs-dir", "../outside"])
            self.assertEqual(rc, 1); self.assertIn("PATH_ESCAPE", json.loads(out)["failed_codes"])


if __name__ == "__main__":
    unittest.main()
