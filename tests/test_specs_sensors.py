"""
Unit, CLI, and F6 self-compliance tests for sensors, traceability, and SPEC-DRIFT.

Purpose:
  Prove five-state fail-closed sensor rules, CommonMark provenance extraction,
  exact P/(M-X) drift scoring, traceability manifest linking, glossary Avoid and
  UID/alias audits, and F6-a/F6-b/F6-c compliance of the three delivered files.
Architectural Boundary:
  Offline Python 3.12+ stdlib unittest suite using isolated temp directories.
Invariants:
  - Module bindings immutable; every method stays <= 50 effective AST lines.
  - Zero bytecode cache creation, network access, or repository file mutation.
"""
from __future__ import annotations

import contextlib, importlib.util, io, json, sys, tempfile, unittest
from pathlib import Path
from typing import Any, Final

_ROOT: Final[Path] = Path(__file__).resolve().parent.parent

def _load(name: str, rel: str) -> Any:
    """Load a repository module by file path and register it in sys.modules."""
    spec = importlib.util.spec_from_file_location(name, _ROOT / rel)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load {rel}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod

_SENS: Final[Any] = _load("spec_governor.specs_sensors", "spec_governor/specs_sensors.py")
_TR: Final[Any] = _load("spec_governor.specs_traceability", "spec_governor/specs_traceability.py")
_RT: Final[Any] = _load("spec_governor.guards_code_runtime", "spec_governor/guards_code_runtime.py")

def _put(path: Path, text: str) -> Path:
    """Write LF-only UTF-8 fixture text, creating parent directories."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    return path

class SpecsSensorsTests(unittest.TestCase):
    """Verify v090-13 sensor, traceability, glossary, and reference contracts."""

    def test_five_states_and_fail_closed_rules(self) -> None:
        """Cover the exact five states, skip rationale rule, and promotion blocks."""
        expected = frozenset(("PASS", "FAIL", "SKIPPED_EXPLICIT", "UNVERIFIED", "ERROR"))
        self.assertIsInstance(_SENS.SENSOR_STATES, frozenset)
        self.assertEqual(_SENS.SENSOR_STATES, expected)
        src = [{"state": "PASS"}, {"state": "FAIL"}, {"state": "UNVERIFIED"}, {"state": "ERROR"},
               {"state": "SKIPPED_EXPLICIT", "justification": "Operator waiver W-1"}]
        out = _SENS.evaluate_sensor_records(src)
        self.assertEqual([r["state"] for r in out], ["PASS", "FAIL", "UNVERIFIED", "ERROR", "SKIPPED_EXPLICIT"])
        self.assertNotIn("ok", src[0])
        bad_skips = [{"state": "SKIPPED_EXPLICIT"}, {"state": "SKIPPED_EXPLICIT", "rationale": "   "}]
        self.assertEqual([r["state"] for r in _SENS.evaluate_sensor_records(bad_skips)], ["UNVERIFIED", "UNVERIFIED"])
        upgrades = [{"state": "PASS", "prior_state": "UNVERIFIED"}, {"state": "PASS", "original_state": "ERROR"},
                    {"state": "PASS", "reported_state": "FAIL"}, {"state": "UNVERIFIED"}]
        self.assertTrue(all(r["state"] != "PASS" for r in _SENS.evaluate_sensor_records(upgrades)))

    def test_commonmark_extraction_and_code_ignoring(self) -> None:
        """Extract claims with heading chain and ignore fenced and inline code."""
        md = "\n".join(["# Mod", "## Rules", "- REQ-AUTH-01: Validate token.", "- Must not leak data.",
                        "```python", "REQ-FAKE-01: fake", "Must: fake", "```", "~~~", "Verify: fake fenced", "~~~",
                        "Mention `Must` and `REQ-INLINE` inline only.", "## Brakes",
                        "| D-1 | HIGH | x | `pairing: check::ok` | PAIRED |", "- Verify: run suite"])
        claims = _SENS.extract_claims(md, "specs/mod.md")
        kinds = {c["kind"] for c in claims}
        self.assertTrue({"REQ", "Must not", "pairing", "Verify"} <= kinds)
        self.assertFalse(any("FAKE" in c["text"] or "REQ-INLINE" in c["text"] for c in claims))
        req = next(c for c in claims if c["claim_id"] == "REQ-AUTH-01")
        self.assertEqual((req["line_start"], req["line_end"], req["source_file"]), (3, 3, "specs/mod.md"))
        self.assertEqual(req["heading_path"], ["Mod", "Rules"])
        self.assertEqual(next(c for c in claims if c["kind"] == "pairing")["node_type"], "table_row")
        sdd = _SENS.extract_claims("Spec: X\nMust:\n  Return a.\nMust not:\n  Leak b.\n", "a.sdd")
        self.assertEqual([c["kind"] for c in sdd], ["Must", "Must not"])

    def test_drift_score_formula_and_zero_denominator(self) -> None:
        """Verify exact P/(M-X), skip exclusion, and zero denominator safety."""
        recs = [{"state": "PASS"}, {"state": "PASS"}, {"state": "FAIL"}, {"state": "SKIPPED_EXPLICIT", "rationale": "ADR-9"}]
        d = _TR.compute_drift_score(recs)
        self.assertEqual((d["P"], d["M"], d["X"]), (2, 4, 1))
        self.assertAlmostEqual(d["score"], 2 / 3)
        self.assertFalse(d["undefined_denominator"])
        self.assertEqual(d["counts"]["FAIL"], 1)
        unjust = _TR.compute_drift_score([{"state": "PASS"}, {"state": "SKIPPED_EXPLICIT", "justification": ""}])
        self.assertEqual((unjust["X"], unjust["score"]), (0, 0.5))
        for zero_case in ([{"state": "SKIPPED_EXPLICIT", "rationale": "w"}], []):
            z = _TR.compute_drift_score(zero_case)
            self.assertEqual(z["score"], 0.0)
            self.assertIs(z["undefined_denominator"], True)

    def test_build_traceability_manifest(self) -> None:
        """Link REQUIREMENT.md to promoted specs, reached surfaces, and score."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _put(root / "specs/auth.md", '---\nuid: "smaf:spec:auth"\naliases: ["auth"]\n---\n# Auth\n\n- Must: rotate keys.\n')
            _put(root / "specs/drafts/auth-DRAFT.md", "# draft\n")
            _put(root / "src/billing/REQUIREMENT.md",
                 '---\nowning_specs:\n  - "specs/auth.md"\n---\n# Req\nDraft ref specs/drafts/auth-DRAFT.md\n'
                 "| Spec Clause | Reached Through | Verification Oracle | Delivery Status |\n| --- | --- | --- | --- |\n"
                 "| `@Bill` | CLI `bill` | `verify:bill` | `DELIVERED` |\n")
            _put(root / "src/billing/SPEC-DRIFT.md",
                 "| Sensor | Kind | Result | Evidence |\n| --- | --- | --- | --- |\n"
                 "| `S1` | `claim-source` | `PASS` | `cmd` |\n| `S2` | `drift-pairing` | `UNVERIFIED` | pending |\n")
            m = _TR.build_traceability_manifest(root, "src/billing")
            self.assertEqual(m["requirement"]["path"], "src/billing/REQUIREMENT.md")
            self.assertIn("specs/auth.md", m["specs"])
            self.assertFalse(any("DRAFT" in p for p in m["specs"]))
            self.assertEqual(m["promoted_specs"][0]["uid"], "smaf:spec:auth")
            self.assertTrue(m["promoted_specs"][0]["claim_count"] >= 1)
            self.assertEqual(m["reached_through"], ["CLI `bill`"])
            self.assertEqual((m["P"], m["M"], m["score"]), (1, 2, 0.5))
            self.assertTrue(m["evidence"] and m["links"][0]["uid"] == "smaf:spec:auth")

    def test_glossary_avoid_and_uid_alias_audits(self) -> None:
        """Detect Avoid terms outside fences and broken uid/alias references."""
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            gloss = _put(d / "GLOSSARY.md", "# G\n### Canon\n- **Avoid:** badterm, old synonym.\n## Avoid\n- legacy-name\n")
            target = _put(d / "target.md", "# T\nbadterm here\n```\nbadterm\n```\nold synonym and legacy-name\n")
            found = _TR.audit_glossary_avoid_terms(gloss, d)
            self.assertEqual({f["term"] for f in found}, {"badterm", "old synonym", "legacy-name"})
            self.assertTrue(all(f["path"] == str(target.resolve()) for f in found))
            _put(d / "specs/a.md", '---\nuid: "u:a"\naliases: ["al-a"]\nreferences: ["al-b"]\n---\nuid: "u:b"\n')
            _put(d / "specs/b.md", '---\nuid: "u:b"\naliases:\n  - al-b\n---\n# B\n')
            _put(d / "specs/c.md", '---\nreferences: ["u:gone"]\n---\nuid: "u:missing"\n```\nuid: "u:fenced"\n```\n')
            refs = _TR.audit_uid_alias_references(d / "specs")
            self.assertEqual({r["ref"] for r in refs}, {"u:gone", "u:missing"})
            self.assertTrue(all(r["path"].endswith("c.md") for r in refs))

    def test_cli_json_modes(self) -> None:
        """Exercise both module CLIs with --json under redirected stdout."""
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            md = _put(d / "s.md", "# H\n- REQ-X-1: Body.\n")
            rec = _put(d / "r.json", json.dumps([{"state": "PASS"}]))
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = _SENS.main([str(md), "--records", str(rec), "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["claim_count"], 1)
            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                rc2 = _TR.main(["--records", str(rec), "--json"])
            self.assertEqual((rc2, json.loads(buf2.getvalue())["score"]), (0, 1.0))

    def test_f6_self_compliance_and_budgets(self) -> None:
        """Verify F6-a/b/c, LF/no-BOM bytes, line budgets, and banned literals."""
        rels = ("spec_governor/specs_sensors.py", "spec_governor/specs_traceability.py", "tests/test_specs_sensors.py")
        limits, texts = (270, 250, 180), []
        for rel, cap in zip(rels, limits):
            raw = (_ROOT / rel).read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf") or b"\r" in raw)
            txt = raw.decode("utf-8")
            self.assertLessEqual(len(txt.splitlines()), cap, rel)
            for verdict in (_RT.validate_f6a_sota_human_comments(txt), _RT.validate_f6b_function_loc_ast(txt),
                            _RT.validate_f6c_no_mutable_globals(txt)):
                self.assertTrue(verdict.ok, (rel, verdict.errors))
            texts.append(txt)
        self.assertLessEqual(sum(len(t.splitlines()) for t in texts), 720)
        blob = "".join(texts)
        bad = ("R" + "13", "ssh-key" + "gen", "allowed_" + "promoters" + ".pub", "Modelo" + "morph",
               "Seven-" + "Option Archetype", "." + "tx" + "t", "__py" + "cache__", "K" + "imi", "Cla" + "ude", "G" + "PT")
        for token in bad:
            self.assertNotIn(token, blob)

    def test_rework_malformed_flags_and_inline_pairing(self) -> None:
        """Cover malformed records, non-bool passed/verified, and paragraph inline pairing."""
        d = _TR.compute_drift_score([{"state": "PASS"}, "garbage", 123, None])
        self.assertEqual((d["M"], d["P"], d["score"]), (4, 1, 0.25))
        mal = _SENS.evaluate_sensor_records(["garbage"])[0]
        self.assertEqual((mal["state"], mal["reason"]), ("UNVERIFIED", "MALFORMED_RECORD"))
        flags = _SENS.evaluate_sensor_records([{"state": "PASS", "passed": 0}, {"state": "PASS", "verified": "false"}, {"state": "PASS", "passed": False}, {"state": "PASS", "verified": True}])
        self.assertEqual([r["state"] for r in flags], ["UNVERIFIED", "UNVERIFIED", "FAIL", "PASS"])
        self.assertEqual(_SENS.extract_claims("Inline `pairing: fake::ok` note.\n", "p.md"), [])

if __name__ == "__main__":
    unittest.main()
