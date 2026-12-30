"""
Unit, CLI, isolation, and self-compliance tests for the `.sdd` validator and docs-check.

Purpose:
  Prove 24+10 rules, `.sdd` grammar, task freeze, widening, and docs-check gates.
Architectural Boundary:
  Offline stdlib unittest suite using tempfile fixtures and `-I -B` subprocesses.
Invariants:
  - Immutable module bindings; every test method stays within 50 effective AST lines.
  - Zero network access, zero repository writes, zero bytecode cache creation.
"""

from __future__ import annotations

import importlib.util, json, subprocess, sys, tempfile, unittest
from pathlib import Path
from typing import Final

_ROOT: Final[Path] = Path(__file__).resolve().parent.parent
_GOV: Final[Path] = _ROOT / "spec_governor"

def _load(name: str, path: Path) -> object:
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod

_V = _load("spec_governor.specs_validate", _GOV / "specs_validate.py")
_DC = _load("spec_governor.specs_docs_check", _GOV / "specs_docs_check.py")
_RT = _load("spec_governor.guards_code_runtime", _GOV / "guards_code_runtime.py")
_R = _V._R

_VALID = """Spec: Metronome Tempo Library
Purpose:
  Clamp requested metronome tempo values deterministically without hardware access.
Owns:
  ./metronome.ts
  @clampTempo
Must:
  Return `20` when input is below `20`.
Must not:
  Open an audio device handle.
Scenario: lower bound clamp
  Given input tempo `10`
  When `@clampTempo` is called
  Then result is `20`
Done when:
  Tests reject invalid bounds with zero device calls.
"""

def _put(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8", newline="\n")
    return path

def _fails(text: str, rid: str) -> bool:
    v = _V.validate_sdd_text(text, "src/metronome.sdd")
    return (not v.ok) and any(rid in e for e in v.errors)

class SpecValidatorTests(unittest.TestCase):
    """Behavioral contract tests for specs_validate and specs_docs_check."""

    def test_rule_table_exact_counts_and_immutability(self) -> None:
        ids = tuple(r.rule_id for r in _R.CONTRACT_RULES) + tuple(r.rule_id for r in _R.DESIGN_RULES)
        expected = tuple(f"SDD-{i:03d}" for i in range(1, 25)) + tuple(f"SDD-DES-{i:03d}" for i in range(1, 11))
        self.assertEqual((len(_R.CONTRACT_RULES), len(_R.DESIGN_RULES)), (24, 10))
        self.assertEqual(ids, expected)
        self.assertEqual(type(_R.RULES_BY_ID).__name__, "mappingproxy")
        self.assertEqual(type(_R.CONTRACT_RULES[0]).__dataclass_params__.frozen, True)

    def test_valid_sdd_and_both_import_modes(self) -> None:
        self.assertTrue(_V.validate_sdd_text(_VALID, "src/metronome.sdd").ok)
        self.assertTrue(_V.validate_sdd_text(_VALID, "src/metronome.sdd", include_design=True).ok)
        code = ("import sys; sys.path.insert(0, sys.argv[1]); import spec_governor.specs_validate as p; "
                "sys.path.insert(0, sys.argv[1] + '/spec_governor'); import specs_validate as s; "
                "t = open(sys.argv[2], encoding='utf-8').read(); assert p.validate_sdd_text(t, 'a.sdd').ok and s.validate_sdd_text(t, 'a.sdd').ok")
        with tempfile.TemporaryDirectory() as tmp:
            r = subprocess.run([sys.executable, "-I", "-B", "-c", code, str(_ROOT), str(_put(Path(tmp) / "a.sdd", _VALID))], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)

    def test_yaml_drive_mutable_tasks_and_grammar_failures(self) -> None:
        drive = _VALID.replace("./metronome.ts", "C:/src/metronome.ts")
        cases = ((_VALID.replace("Spec:", "---\nSpec:", 1), "SDD-002"), (drive, "SDD-009"),
                 (_VALID.replace("./metronome.ts", "~/src/metronome.ts"), "SDD-009"),
                 (_VALID.replace("Done when:", "Tasks:\n  [x] #1 done\n\nDone when:"), "SDD-018"),
                 (_VALID.replace("./metronome.ts", "./other.sdd"), "SDD-011"),
                 (_VALID.replace("  Clamp", "   Clamp"), "SDD-004"),
                 (_VALID.replace("Clamp requested", "Implement requested"), "SDD-017"))
        for text, rid in cases:
            with self.subTest(rid=rid):
                self.assertTrue(_fails(text, rid), rid)

    def test_authority_widening_and_post_signature_task_mutation(self) -> None:
        w1 = _V.detect_authority_widening("Spec: A\nOwns:\n  ./a.ts\nCan modify:\n  ./a.ts\n", "Spec: A\nOwns:\n  ./a.ts\n  ./b.ts\nCan modify:\n  ./a.ts\n  ./c.ts\n")
        w2 = _V.detect_authority_widening("Spec: A\nOwns:\n  ./a.ts\n", "Spec: A\nOwns:\n  ./a.ts\n  ./b.ts\n")
        self.assertFalse(w1.ok)
        self.assertEqual(w2.code, "AUTHORITY_WIDENING")
        self.assertTrue(_V.detect_authority_widening("Spec: A\nOwns:\n  ./a.ts\n  ./b.ts\n", "Spec: A\nOwns:\n  ./a.ts\n").ok)
        self.assertEqual(_V.detect_authority_widening("Spec: A\nOwns:\n  ./src/\n", "Spec: A\nOwns:\n  ./src/../secrets/key.py\n").code, "AUTHORITY_WIDENING")
        self.assertEqual(_V.detect_authority_widening("Spec: A\nOwns:\n  ./src/*.py\n", "Spec: A\nOwns:\n  ./src/nested/evil.py\n").code, "AUTHORITY_WIDENING")
        self.assertTrue(_V.detect_authority_widening("Spec: A\nOwns:\n  ./src/*.py\n", "Spec: A\nOwns:\n  ./src/ok.py\n").ok)
        for root_grant in ("/**", "./**", "/*", "./*", "**", "**/*"):
            self.assertTrue(_fails(_VALID.replace("./metronome.ts", root_grant), "SDD-020"), root_grant)
        t0 = _VALID.replace("Done when:", "Tasks:\n  [ ] #1 Parse tempo\nDone when:")
        self.assertTrue(_V.detect_post_signature_task_mutation(t0, t0).ok)
        tm = _V.detect_post_signature_task_mutation(t0, t0.replace("#1 Parse tempo", "#1 Skip tempo"))
        self.assertFalse(tm.ok)
        self.assertIn("TASK_MUTATION", str(tm.errors))

    def test_docs_check_broken_link_owns_and_uid_collisions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            _put(d / "a.sdd", "Spec: A\nOwns:\n  ./shared.ts\n")
            _put(d / "clean.md", '---\nuid: "u:1"\naliases: ["al-1"]\n---\n[ok](./b.md) `[ex](./no.md)` ``[ex2](./no2.md)``\n')
            (d / "a" / "sub").mkdir(parents=True)
            _put(d / "a" / "one.sdd", "Spec: One\nOwns:\n  ./*.py\n")
            _put(d / "a" / "sub" / "two.sdd", "Spec: Two\nOwns:\n  ./x.py\n")
            _put(d / "b.md", "# B\n")
            self.assertTrue(_DC.check_docs(d).ok)
            _put(d / "broken.md", "[bad](./missing-target.md)\n")
            self.assertEqual(_DC.check_docs(d).code, "DOCS_LINK_BROKEN")
            (d / "broken.md").unlink()
            _put(d / "b2.sdd", "Spec: B\nOwns:\n  ./shared.ts\n")
            self.assertTrue(any("Owns" in e and "collision" in e for e in _DC.check_docs(d).errors))
            (d / "b2.sdd").unlink()
            _put(d / "b.md", '---\nuid: "u:2"\naliases: [u:1]\n---\n')
            self.assertTrue(any("DOCS_UID_COLLISION" in e for e in _DC.check_docs(d).errors))

    def test_cli_subprocess_and_docs_check_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            ok_f, bad_f = _put(d / "ok.sdd", _VALID), _put(d / "bad.sdd", _VALID + "\n---\n")
            r_ok = subprocess.run([sys.executable, "-I", "-B", str(_GOV / "specs_validate.py"), str(ok_f)], capture_output=True, text=True)
            r_bad = subprocess.run([sys.executable, "-I", "-B", str(_GOV / "specs_validate.py"), str(bad_f)], capture_output=True, text=True)
            self.assertEqual((r_ok.returncode, json.loads(r_ok.stdout)["ok"]), (0, True))
            self.assertEqual((r_bad.returncode, json.loads(r_bad.stdout)["ok"]), (1, False))
            clean_dir = Path(tmp) / "clean"
            clean_dir.mkdir()
            _put(clean_dir / "only.sdd", _VALID)
            r_docs = subprocess.run([sys.executable, "-I", "-B", str(_GOV / "specs_docs_check.py"), "docs-check", str(clean_dir)], capture_output=True, text=True)
            self.assertEqual(r_docs.returncode, 0, r_docs.stdout)

    def test_f6_dogfood_encoding_and_line_budget(self) -> None:
        rels = ("spec_governor/specs_sdd_rules.py", "spec_governor/specs_validate.py", "spec_governor/specs_docs_check.py", "tests/test_specs_validate.py")
        total = 0
        for rel in rels:
            data = (_ROOT / rel).read_bytes()
            txt = data.decode("utf-8")
            self.assertFalse(data.startswith(b"\xef\xbb\xbf") or b"\r" in data)
            for v in (_RT.validate_f6a_sota_human_comments(txt), _RT.validate_f6b_function_loc_ast(txt), _RT.validate_f6c_no_mutable_globals(txt)):
                self.assertTrue(v.ok, (rel, v.errors))
            total += len(txt.splitlines())
            self.assertLessEqual(len(txt.splitlines()), 300)
        self.assertLessEqual(total, 780)
        blob = "".join((_ROOT / r).read_text(encoding="utf-8") for r in rels)
        for bad in ("R" + "13", "ssh-key" + "gen", "allowed_" + "promoters" + ".pub", "Modelo" + "morph", "." + "tx" + "t", "__py" + "cache__"):
            self.assertNotIn(bad, blob)

if __name__ == "__main__":
    unittest.main()
