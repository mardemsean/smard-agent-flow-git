"""
Unit tests for specs-help, specs-guides, specs-explain, and specs-size commands.

Purpose:
  Verify HELPER.md parity, 10 how-to + 16 role guide discovery (including
  specs-event.md), exact line-span explanations for .sdd and ADR files, and
  advisory COSMIC CFP + 7-dimension + Fan-In sizing (never blocking small specs).

Architectural Boundary:
  Loads sibling modules directly by file path via importlib so tests pass under
  isolated python -I -B as well as standard unittest discover.

Invariants:
  - Module-level bindings are immutable (Final or loaded module references).
  - Every function stays within 50 effective executable AST lines.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Final

_ROOT: Final[Path] = Path(__file__).resolve().parent.parent


def _load(name: str, rel: str) -> Any:
    """Load a spec_governor module directly by path for python -I safety."""
    spec = importlib.util.spec_from_file_location(name, _ROOT / rel)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


_MENU: Final[Any] = _load("spec_governor.specs_menu_docs", "spec_governor/specs_menu_docs.py")
_SIZE: Final[Any] = _load("spec_governor.specs_size", "spec_governor/specs_size.py")


def _capture(fn: Any, root: Path, argv: list[str]) -> tuple[int, str]:
    """Invoke a run_* handler capturing raw UTF-8 stdout."""
    buf = io.BytesIO()
    wrapper = io.TextIOWrapper(buf, encoding="utf-8")
    with contextlib.redirect_stdout(wrapper):
        rc = fn(root, argv)
    wrapper.flush()
    return rc, buf.getvalue().decode("utf-8")


class TestSpecsMenuDocsAndSize(unittest.TestCase):
    """Test suite verifying specs-help, specs-guides, specs-explain, and specs-size."""

    def test_help_parity_matches_helper_md_and_detects_drift(self) -> None:
        """Confirm specs-help matches HELPER.md's 7 commands and flags drift."""
        rc, out = _capture(_MENU.run_help, _ROOT, ["--json"])
        self.assertEqual(rc, 0)
        data = json.loads(out)
        self.assertTrue(data["ok"])
        self.assertEqual(len(data["commands"]), 7)
        self.assertTrue(data["parity"]["ok"])
        with tempfile.TemporaryDirectory() as tmp:
            troot = Path(tmp)
            helper = troot / "docs/production-workflow/spec-ontology/HELPER.md"
            helper.parent.mkdir(parents=True)
            helper.write_text("| `specs-help` | demo |\n", encoding="utf-8")
            rc_bad, out_bad = _capture(_MENU.run_help, troot, ["--json"])
            self.assertEqual(rc_bad, 1)
            self.assertFalse(json.loads(out_bad)["parity"]["ok"])

    def test_guides_lists_10_howto_and_16_roles_with_search_and_show(self) -> None:
        """Verify all 10 how-to guides and 16 roles (including specs-event) resolve."""
        rc, out = _capture(_MENU.run_guides, _ROOT, ["--json"])
        self.assertEqual(rc, 0)
        data = json.loads(out)
        self.assertEqual(data["counts"], {"how_to": 10, "roles": 16})
        slugs = {g["slug"] for g in data["guides"]}
        self.assertIn("specs-event", slugs)
        rc_s, out_s = _capture(_MENU.run_guides, _ROOT, ["--search", "event", "--json"])
        self.assertEqual(rc_s, 0)
        self.assertIn("specs-event", {g["slug"] for g in json.loads(out_s)["guides"]})
        rc_sh, out_sh = _capture(_MENU.run_guides, _ROOT, ["--show", "01", "--json"])
        self.assertEqual(rc_sh, 0)
        self.assertIn("How-To 01", json.loads(out_sh)["content"])
        rc_ev, out_ev = _capture(_MENU.run_guides, _ROOT, ["--show", "specs-event"])
        self.assertEqual(rc_ev, 0)
        self.assertIn("specs-event", out_ev)
        rc_miss, _ = _capture(_MENU.run_guides, _ROOT, ["--show", "nonexistent-xyz"])
        self.assertEqual(rc_miss, 1)

    def test_explain_sdd_and_adr_with_line_spans_and_escape_guard(self) -> None:
        """Explain .sdd and ADR files accurately and block path traversal escapes."""
        with tempfile.TemporaryDirectory() as tmp:
            troot = Path(tmp)
            sdd = troot / "sample.sdd"
            sdd.write_text(
                "Spec: Demo Service\n\nPurpose:\n  Validate inputs.\n\nOwns:\n  ./demo.py\n\n"
                "Must:\n  Return deterministic output.\n\nMust not:\n  Drop errors silently.\n\n"
                "Forbids:\n  ./legacy.py\n",
                encoding="utf-8",
            )
            rc, out = _capture(_MENU.run_explain, troot, ["sample.sdd", "--json"])
            self.assertEqual(rc, 0)
            payload = json.loads(out)
            sections = {c["section"]: c for c in payload["clauses"]}
            for key in ("Spec", "Purpose", "Owns", "Must", "Must not", "Forbids"):
                self.assertIn(key, sections)
            self.assertEqual(sections["Spec"]["start_line"], 1)
            adr = troot / "ADR-001-storage.md"
            adr.write_text(
                "# ADR-001: Storage\n\nStatus: Accepted\nSupersedes: ADR-000\n\n"
                "## Decision\nUse WAL mode.\n\n### Applies To\n- src/**\n",
                encoding="utf-8",
            )
            rc_a, out_a = _capture(_MENU.run_explain, troot, ["ADR-001-storage.md", "--json"])
            self.assertEqual(rc_a, 0)
            adr_sections = {c["section"] for c in json.loads(out_a)["clauses"]}
            self.assertTrue({"Status", "Supersedes", "Decision", "Applies To"}.issubset(adr_sections))
            rc_esc, _ = _capture(_MENU.run_explain, troot, ["../outside.sdd"])
            self.assertEqual(rc_esc, 1)

    def test_size_cosmic_seven_dimensions_fan_in_and_tiny_spec_ok(self) -> None:
        """Verify COSMIC CFP, 7 dimensions, Fan-In count, and ok=True on tiny specs."""
        with tempfile.TemporaryDirectory() as tmp:
            troot = Path(tmp)
            target = troot / "billing.sdd"
            target.write_text(
                "Spec: Billing\n\nOwns:\n  ./billing.py\n\nAccepts:\n  invoice payload\n\n"
                "Returns:\n  receipt\n\nRaises:\n  @BillingError\n\nCan read:\n  ./policy.py\n\n"
                "Must:\n  Persist invoice in database safely.\n\nMust not:\n  Expose PII or secrets.\n\n"
                "Done when:\n  Negative and positive tests pass.\n",
                encoding="utf-8",
            )
            caller = troot / "api.sdd"
            caller.write_text("Spec: API\n\nReferences:\n  ./billing.sdd\n", encoding="utf-8")
            other = troot / "job.sdd"
            other.write_text("Spec: Job\n\nDepends on:\n  ./billing.sdd\n", encoding="utf-8")
            rc, out = _capture(_SIZE.run_size, troot, ["billing.sdd", "--json"])
            self.assertEqual(rc, 0)
            rep = json.loads(out)
            self.assertTrue(rep["ok"])
            self.assertGreater(rep["cosmic"]["cfp"], 0)
            for k in ("entry", "exit", "read", "write", "cfp"):
                self.assertGreaterEqual(rep["cosmic"][k], 1)
            self.assertEqual(rep["fan_in"], 2)
            self.assertEqual(rep["referenced_by"], ["api.sdd", "job.sdd"])
            self.assertEqual(len(rep["dimensions"]), 7)
            tiny = troot / "tiny.sdd"
            tiny.write_text("Spec: Tiny\n", encoding="utf-8")
            rc_t, out_t = _capture(_SIZE.run_size, troot, ["tiny.sdd", "--json"])
            self.assertEqual(rc_t, 0)
            self.assertTrue(json.loads(out_t)["ok"])

    def test_standalone_isolated_cli_entrypoints(self) -> None:
        """Smoke-test both modules directly via python -I -B."""
        p_help = subprocess.run(
            [sys.executable, "-I", "-B", str(_ROOT / "spec_governor/specs_menu_docs.py"), "help", "--json"],
            capture_output=True, text=True, encoding="utf-8", check=False,
        )
        self.assertEqual(p_help.returncode, 0, p_help.stderr)
        self.assertTrue(json.loads(p_help.stdout)["ok"])
        p_size = subprocess.run(
            [sys.executable, "-I", "-B", str(_ROOT / "spec_governor/specs_size.py"), "docs/production-workflow/spec-ontology/specs-event.md", "--json"],
            capture_output=True, text=True, encoding="utf-8", check=False,
        )
        self.assertEqual(p_size.returncode, 0, p_size.stderr)
        self.assertTrue(json.loads(p_size.stdout)["ok"])

    def test_rework_regressions_binary_show_empty_can_modify_fanin_and_reporoot(self) -> None:
        """Cover W3-14-02..06: Can modify/read, binary UTF-8 guard, --show '', exact Fan-In, --repo-root."""
        rc_empty, _ = _capture(_MENU.run_guides, _ROOT, ["--show", ""])
        self.assertEqual(rc_empty, 1)
        with tempfile.TemporaryDirectory() as tmp:
            troot = Path(tmp)
            sdd = troot / "auth.sdd"
            sdd.write_text("Spec: Auth\n\nCan modify:\n  ./auth.py\n\nCan read:\n  ./policy.py\n", encoding="utf-8")
            rc_ex, out_ex = _capture(_MENU.run_explain, troot, ["auth.sdd", "--json"])
            self.assertEqual(rc_ex, 0)
            secs = {c["section"] for c in json.loads(out_ex)["clauses"]}
            self.assertTrue({"Can modify", "Can read"}.issubset(secs))
            raw_bin = troot / "blob.sdd"
            raw_bin.write_bytes(b"\xff\xfe\x00\x80")
            self.assertEqual(_capture(_MENU.run_explain, troot, ["blob.sdd", "--json"])[0], 1)
            self.assertEqual(_capture(_SIZE.run_size, troot, ["blob.sdd", "--json"])[0], 1)
            api = troot / "api.sdd"
            api.write_text("Spec: Api\n", encoding="utf-8")
            (troot / "caller.sdd").write_text("Spec: C\n\nReferences:\n  ./capital.sdd\n", encoding="utf-8")
            (troot / "real.sdd").write_text("Spec: R\n\nReferences:\n  ./api.sdd\n", encoding="utf-8")
            rc_fi, out_fi = _capture(_SIZE.run_size, troot, ["api.sdd", "--json"])
            self.assertEqual(rc_fi, 0)
            self.assertEqual(json.loads(out_fi)["referenced_by"], ["real.sdd"])
        p_eq = subprocess.run(
            [sys.executable, "-I", "-B", str(_ROOT / "spec_governor/specs_size.py"), f"--repo-root={_ROOT}", "docs/production-workflow/spec-ontology/specs-event.md", "--json"],
            capture_output=True, text=True, encoding="utf-8", check=False,
        )
        self.assertEqual(p_eq.returncode, 0, p_eq.stderr)
        p_miss = subprocess.run(
            [sys.executable, "-I", "-B", str(_ROOT / "spec_governor/specs_size.py"), "--repo-root"],
            capture_output=True, text=True, encoding="utf-8", check=False,
        )
        self.assertEqual(p_miss.returncode, 1)


if __name__ == "__main__":
    unittest.main()
