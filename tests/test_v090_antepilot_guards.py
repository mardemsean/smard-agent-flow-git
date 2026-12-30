"""
Comprehensive positive, negative, CLI, and dogfood tests for SMard-Agent-Flow v0.9.0 guards.

Purpose:
  Prove every F1..F7-c validator rejects its forbidden pattern with the exact
  machine-readable code, approves the valid flow, runs via CLI, and passes
  self-compliance (F6-a, F6-b, F6-c) across all new v0.9.0 Python modules.

Architectural Boundary:
  Offline stdlib unittest suite resolving repository modules relative to __file__
  with zero network access, zero external paths, and zero repository mutations.

Invariants:
  - Every module-level binding is immutable (Final, tuple, or loaded module reference).
  - Every test method stays within 50 effective executable AST lines.
  - Temporary files, if any, use tempfile exclusively (none needed here).
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path
from typing import Any, Final

_REPO_ROOT: Final[Path] = Path(__file__).resolve().parent.parent
_CLI_PATH: Final[Path] = _REPO_ROOT / "spec_governor" / "v090_guards.py"
_BACKTICK: Final[str] = chr(96)
_DOGFOOD_FILES: Final[tuple[str, ...]] = (
    "spec_governor/guards_doc_ui.py",
    "spec_governor/guards_code_runtime.py",
    "spec_governor/v090_guards.py",
    "tests/test_v090_antepilot_guards.py",
)


def _load_guards_module() -> Any:
    """Load spec_governor/v090_guards.py safely by file path under isolated mode."""
    spec = importlib.util.spec_from_file_location("spec_governor.v090_guards", _CLI_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Failed to load {str(_CLI_PATH)}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["spec_governor.v090_guards"] = mod
    spec.loader.exec_module(mod)
    return mod


_G: Final[Any] = _load_guards_module()


def _build_seven_options_md() -> str:
    """Return a valid seven-option Markdown decision artifact with data separation."""
    lines = [f"- Option {i}: Approach {i} trade-off analysis." for i in range(1, 8)]
    lines.append("Evidence: Measured latency 12ms; Estimated memory 40MB.")
    lines.append("Comparison: Benefit is clarity; Cost and Risk remain bounded.")
    return "\n".join(lines)


def _build_sticky_html() -> str:
    """Return a valid neutral commercial HTML snippet with sticky 14..24 step-2 bar."""
    return (
        '<html data-smaf-audience="commercial-product"><head><style>'
        ":root { color-scheme: light dark; }"
        ".bar { position: sticky; top: 0; }"
        "@media (prefers-color-scheme: dark) { body { background: #111; } }"
        "</style></head><body>"
        '<div class="bar"><button aria-label="Diminuir fonte">\u2212</button>'
        '<button aria-label="Aumentar fonte">+</button></div>'
        "<script>const minPx=14, maxPx=24, step=2;</script>"
        "<table><tr><th>Item</th><td>Short neutral description</td></tr></table>"
        "</body></html>"
    )


def _build_valid_contract() -> dict[str, Any]:
    """Return a valid two-stage Miner -> Classifier JSON payload."""
    return {
        "miner_report": {
            "window_days": 45,
            "cross_workspace": True,
            "clusters": [
                {
                    "cluster_id": "c-01",
                    "initiative_slug": "agents-factory",
                    "confidence": 0.92,
                    "evidence_refs": ["conv-1:summary", "repo:README.md"],
                    "member_sessions": ["s-1", "s-2"],
                }
            ],
        },
        "classifier_plan": {
            "assignments": [
                {
                    "session_id": "s-1",
                    "thematic_emojis": "\U0001f916\U0001f6f8",
                    "two_word_core": "Agents Factory",
                    "display_tag": "\u25b8 \U0001f916\U0001f6f8 Agents Factory:",
                    "requires_title_rename_consent": True,
                }
            ]
        },
    }


def _build_python_fn(name: str, body_lines: int) -> str:
    """Generate a documented Python function with an exact number of executable lines."""
    header = (
        '"""\nPurpose: fixture.\nInvariants: bounded.\n"""\n'
        f"def {name}(x: int) -> int:\n"
        '    """Compute deterministic test sum."""\n'
    )
    stmts = [f"    x += {i}" for i in range(max(body_lines - 1, 0))]
    return header + "\n".join(stmts) + "\n    return x\n"


class TestV090AntepilotGuards(unittest.TestCase):
    """Positive, negative, CLI, and dogfood checks for all thirteen v0.9.0 guards."""

    def test_f1_intent_certification(self) -> None:
        """Reject uncertified prespec artifacts and approve certified or plain docs."""
        bad_tpl = '---\ndoc_id: "TPL-04"\nintent_certified: false\n---\n# What'
        bad_tbl = "| Crate | Version |\n|---|---|\n| serde | 1.0 |"
        bad_rcpt = 'doc_id: "TPL-13"\nintent_certification_receipt: "{{PENDING}}"'
        for text in (bad_tpl, bad_tbl, bad_rcpt):
            verdict = _G.validate_f1_intent_certification(text)
            self.assertFalse(verdict.ok)
            self.assertEqual(verdict.code, "F1_UNCERTIFIED_INTENT")
        self.assertTrue(_G.validate_f1_intent_certification('doc_id: "TPL-04"\nintent_certified: true').ok)
        self.assertTrue(
            _G.validate_f1_intent_certification('doc_id: "TPL-13"\nintent_certification_receipt: "rcpt-901"').ok
        )
        self.assertTrue(_G.validate_f1_intent_certification("# Ordinary notes\nPlain text only.").ok)

    def test_f2_seven_options_and_clarification(self) -> None:
        """Enforce naming, zero prechecks, seven-option floor, and measured/estimated split."""
        misnamed_en = _build_seven_options_md() + "\nSeven-Option Archetype"
        misnamed_pt = _build_seven_options_md() + "\nArqu\u00e9tipo das Sete Op\u00e7\u00f5es"
        for text in (misnamed_en, misnamed_pt):
            self.assertEqual(_G.validate_f2_seven_options_clarification(text).code, "F2_MISNAMED_ARCHETYPE")
        self.assertEqual(
            _G.validate_f2_seven_options_clarification('<input type="checkbox" checked />').code,
            "F2_PRECHECKED_OPTION",
        )
        self.assertEqual(
            _G.validate_f2_seven_options_clarification("- [x] Option 1\n" + _build_seven_options_md()).code,
            "F2_PRECHECKED_OPTION",
        )
        few = "- Option 1: A\n- Option 2: B\nMeasured 1ms Estimated 2ms Benefit X Risk Y"
        self.assertEqual(_G.validate_f2_seven_options_clarification(few).code, "F2_INSUFFICIENT_OPTIONS")
        no_data = "\n".join(f"- Option {i}: Choice {i}" for i in range(1, 8))
        self.assertEqual(_G.validate_f2_seven_options_clarification(no_data).code, "F2_MISSING_CLARIFICATION_DATA")
        self.assertTrue(_G.validate_f2_seven_options_clarification(_build_seven_options_md()).ok)
        finite_dict = {
            "options": [{"id": "a", "checked": False}, {"id": "b", "checked": False}],
            "finite_domain_justification": "Boolean TLS toggle admits only two genuine runtime states.",
            "evidence": "Measured 4ms handshake; Estimated 1ms overhead; Benefit security; Cost CPU.",
        }
        self.assertTrue(_G.validate_f2_seven_options_clarification(finite_dict).ok)
        split_dict = {
            "decisions": [
                {"options": [{"id": f"a{i}"} for i in range(2)]},
                {"options": [{"id": f"b{i}"} for i in range(5)]},
            ],
            "evidence": "Measured 4ms; Estimated 1ms; Benefit security; Risk drift.",
        }
        self.assertEqual(_G.validate_f2_seven_options_clarification(split_dict).code, "F2_INSUFFICIENT_OPTIONS")

    def test_f3a_audience_palette(self) -> None:
        """Separate commercial neutral themes from private operator neon reports."""
        self.assertEqual(_G.validate_f3a_audience_palette("<html><body>Hi</body></html>").code, "F3A_MISSING_AUDIENCE")
        neon_prod = '<html data-smaf-audience="commercial-product" style="color:#00f5ff">dark light prefers-color-scheme</html>'
        self.assertEqual(_G.validate_f3a_audience_palette(neon_prod).code, "F3A_NEON_CONTAMINATION_IN_PRODUCT")
        one_theme = '<html data-smaf-audience="commercial-product"><body>plain</body></html>'
        self.assertEqual(_G.validate_f3a_audience_palette(one_theme).code, "F3A_NEON_CONTAMINATION_IN_PRODUCT")
        self.assertTrue(_G.validate_f3a_audience_palette(_build_sticky_html()).ok)
        private = '<html data-smaf-audience="personal-operator-report" style="color:#00f5ff">wireGlow</html>'
        self.assertTrue(_G.validate_f3a_audience_palette(private).ok)

    def test_f3b_cell_prose_ceiling(self) -> None:
        """Reject table cells exceeding word or character ceilings while ignoring scripts."""
        long_words = " ".join(["word"] * 29)
        self.assertEqual(
            _G.validate_f3b_cell_prose_ceiling(f"<table><tr><td>{long_words}</td></tr></table>").code,
            "F3B_CELL_PROSE_OVERFLOW",
        )
        long_chars = "x" * 201
        self.assertEqual(
            _G.validate_f3b_cell_prose_ceiling(f"<table><tr><th>{long_chars}</th></tr></table>").code,
            "F3B_CELL_PROSE_OVERFLOW",
        )
        ok_html = f"<table><tr><td>Short summary</td></tr></table><script>{long_chars}</script>"
        self.assertTrue(_G.validate_f3b_cell_prose_ceiling(ok_html).ok)

    def test_f3c_sticky_font_bar(self) -> None:
        """Require sticky top-0 bar with decrease/increase buttons for 14..24 step 2."""
        bad_fixed = _build_sticky_html().replace("position: sticky", "position: fixed")
        self.assertEqual(_G.validate_f3c_sticky_font_bar(bad_fixed).code, "F3C_MISSING_STICKY_FONT_BAR")
        bad_step = _build_sticky_html().replace("step=2", "step=5")
        self.assertEqual(_G.validate_f3c_sticky_font_bar(bad_step).code, "F3C_MISSING_STICKY_FONT_BAR")
        self.assertTrue(_G.validate_f3c_sticky_font_bar(_build_sticky_html()).ok)

    def test_f4_operator_reply_and_tts(self) -> None:
        """Reject inline backticks, >25-word sentences, buried questions; clean TTS output."""
        self.assertEqual(
            _G.validate_f4_operator_reply_and_tts(f"Use {_BACKTICK}ls{_BACKTICK} here.").code,
            "F4_INLINE_BACKTICK_U0060",
        )
        long_sent = " ".join(["palavra"] * 26) + "."
        self.assertEqual(_G.validate_f4_operator_reply_and_tts(long_sent).code, "F4_SENTENCE_WORD_CEILING")
        buried = "Qual caminho prefere?\nSeguimos com a leitura final."
        self.assertEqual(_G.validate_f4_operator_reply_and_tts(buried).code, "F4_BURIED_QUESTION")
        good = (
            "---\n\u25b8 \U0001f916 Motor Guards: Os testes locais fecharam bem com consulta "
            "[doc](https://example.com/a?x=1).\n"
            f"{_BACKTICK * 3}python\nx = `{1}`\n{_BACKTICK * 3}\n"
            "a) read_file  \nPodemos seguir agora?"
        )
        self.assertTrue(_G.validate_f4_operator_reply_and_tts(good).ok)
        raw_tts = "---\n\u25b8 \U0001f916\U0001f6f8 Agents Factory: **Resposta** \u00e0s 10h \u00e0 noite."
        spoken = _G.normalize_for_tts(raw_tts)
        self.assertNotIn("\u25b8", spoken)
        self.assertNotIn("\U0001f916", spoken)
        self.assertNotIn("**", spoken)
        self.assertIn("\u00e0s 10h \u00e0 noite.", spoken)

    def test_f5_session_tag_and_contract(self) -> None:
        """Validate session tag compaction, opening anchor rules, and Miner->Classifier JSON."""
        self.assertEqual(
            _G.compact_session_tag("\U0001f916\U0001f916\U0001f6f8Agents Factory and Session Panel"),
            "\U0001f916\U0001f916\U0001f6f8 Agents Factory",
        )
        self.assertEqual(_G.compact_session_tag("Sess\u00e3o Arquitetura do Motor"), "Arquitetura do Motor")
        self.assertEqual(
            _G.validate_f5_session_tag("\u25b8 Sess\u00e3o Agents Factory: pronto.").code,
            "F5_INVALID_SESSION_TAG",
        )
        self.assertEqual(
            _G.validate_f5_session_tag("\u25b8 \U0001f916 Agents Factory Panel Extra: pronto.").code,
            "F5_INVALID_SESSION_TAG",
        )
        self.assertTrue(_G.validate_f5_session_tag("\u25b8 \U0001f916\U0001f6f8 Agents Factory: pronto.").ok)
        self.assertTrue(_G.validate_f5_miner_classifier_contract(_build_valid_contract()).ok)
        bad_contract = _build_valid_contract()
        bad_contract["miner_report"]["window_days"] = 30
        self.assertEqual(
            _G.validate_f5_miner_classifier_contract(bad_contract).code,
            "F5_INVALID_MINER_CLASSIFIER_CONTRACT",
        )
        bad_consent = _build_valid_contract()
        bad_consent["classifier_plan"]["assignments"][0]["requires_title_rename_consent"] = "yes"
        self.assertEqual(
            _G.validate_f5_miner_classifier_contract(bad_consent).code,
            "F5_INVALID_MINER_CLASSIFIER_CONTRACT",
        )

    def test_f6a_sota_human_comments(self) -> None:
        """Require header purpose/invariants, public docs, and Rust missing_docs directive."""
        self.assertEqual(_G.validate_f6a_sota_human_comments("def run():\n    return 1\n", "python").code, "F6A_MISSING_SOTA_COMMENTS")
        good_py = _build_python_fn("run", 2)
        self.assertTrue(_G.validate_f6a_sota_human_comments(good_py, "python").ok)
        bad_rs = "//! Purpose: demo.\n//! Invariants: pure.\npub fn run() {}\n"
        self.assertEqual(
            _G.validate_f6a_sota_human_comments(bad_rs, "rust", filename="lib.rs").code,
            "F6A_MISSING_SOTA_COMMENTS",
        )
        good_rs = "#![deny(missing_docs)]\n//! Purpose: demo.\n//! Invariants: pure.\n/// Run task.\npub fn run() {}\n"
        self.assertTrue(_G.validate_f6a_sota_human_comments(good_rs, "rust", filename="lib.rs").ok)
        bad_js = "// Purpose: demo.\n// Invariants: pure.\nexport function go() {}\n"
        self.assertEqual(_G.validate_f6a_sota_human_comments(bad_js, "ts").code, "F6A_MISSING_SOTA_COMMENTS")
        good_js = "// Purpose: demo.\n// Invariants: pure.\n/** Run go. */\nexport function go() {}\n"
        self.assertTrue(_G.validate_f6a_sota_human_comments(good_js, "ts").ok)

    def test_f6b_function_loc_ast(self) -> None:
        """Enforce 50 effective lines across Python, Rust, and JS while exempting @generated."""
        self.assertEqual(_G.validate_f6b_function_loc_ast(_build_python_fn("big", 51), "python").code, "F6B_FUNCTION_LOC_EXCEEDED")
        ok_py = _build_python_fn("exact", 50) + "\n# comment\n\n"
        self.assertTrue(_G.validate_f6b_function_loc_ast(ok_py, "python").ok)
        self.assertTrue(_G.validate_f6b_function_loc_ast("# @generated\n" + _build_python_fn("gen", 60), "python").ok)
        rs_big = "fn big() {\n" + "\n".join(f'    let u{i} = "http://x";' for i in range(52)) + "\n}\n"
        self.assertEqual(_G.validate_f6b_function_loc_ast(rs_big, "rust").code, "F6B_FUNCTION_LOC_EXCEEDED")
        js_ok = "function ok() {\n" + "\n".join(f"  const a{i} = {i};" for i in range(10)) + "\n}\n"
        self.assertTrue(_G.validate_f6b_function_loc_ast(js_ok, "js").ok)

    def test_f6c_no_mutable_globals(self) -> None:
        """Reject mutable module globals, global keyword, AppState, and Rust static mut."""
        for bad_py in (
            "CACHE = {}\n",
            "from typing import Final\nCACHE: Final[dict[str, int]] = {}\n",
            "class AppState:\n    pass\n",
            "def bump():\n    global x\n    x = 1\n",
        ):
            self.assertEqual(_G.validate_f6c_no_mutable_globals(bad_py, "python").code, "F6C_MUTABLE_GLOBAL_STATE")
        ok_py = 'import re\nfrom typing import Final\nTAGS: Final[frozenset[str]] = frozenset({"a"})\nPAT: Final = re.compile("x")\n'
        self.assertTrue(_G.validate_f6c_no_mutable_globals(ok_py, "python").ok)
        self.assertEqual(_G.validate_f6c_no_mutable_globals("static mut G: i32 = 0;", "rust").code, "F6C_MUTABLE_GLOBAL_STATE")
        self.assertEqual(_G.validate_f6c_no_mutable_globals("window.state = 1;", "js").code, "F6C_MUTABLE_GLOBAL_STATE")
        self.assertEqual(_G.validate_f6c_no_mutable_globals("const AppState = {};", "ts").code, "F6C_MUTABLE_GLOBAL_STATE")
        self.assertTrue(_G.validate_f6c_no_mutable_globals("const LIMIT: usize = 50;", "rust").ok)

    def test_f7a_hook_banner_sanitization(self) -> None:
        """Block handoff word in visible hook banners while allowing continuity documents."""
        self.assertEqual(
            _G.validate_f7a_hook_banner_sanitization("Run handoff immediately.").code,
            "F7A_HANDOFF_VOCAB_LEAK",
        )
        self.assertTrue(_G.validate_f7a_hook_banner_sanitization("Session checkpoint healthy.").ok)
        self.assertTrue(
            _G.validate_f7a_hook_banner_sanitization("Continuity handoff ledger.", is_continuity_artifact=True).ok
        )

    def test_f7b_busd_preflight_order(self) -> None:
        """Require prior BUS-D preflight record and reject ratified topics in list or dict schemas."""
        html = '<div data-handshake-topic="panel-ui"></div>'
        self.assertEqual(
            _G.validate_f7b_busd_preflight_order("<div>no attr</div>", {}).code,
            "F7B_MISSING_PREFLIGHT_ORDER",
        )
        self.assertEqual(
            _G.validate_f7b_busd_preflight_order(html, {"ratified_topics": ["panel-ui"]}).code,
            "F7B_DUPLICATE_RATIFIED_TOPIC",
        )
        dict_ratified = {"ratified_topics": {"panel-ui": {"status": "RATIFIED"}}}
        self.assertEqual(
            _G.validate_f7b_busd_preflight_order(html, dict_ratified).code,
            "F7B_DUPLICATE_RATIFIED_TOPIC",
        )
        self.assertEqual(
            _G.validate_f7b_busd_preflight_order(html, {"busd_preflight_checks": []}).code,
            "F7B_MISSING_PREFLIGHT_ORDER",
        )
        wrong_session = {"busd_preflight_checks": [{"topic_key": "panel-ui", "session_id": "s-other"}]}
        self.assertEqual(
            _G.validate_f7b_busd_preflight_order(html, wrong_session, session_id="s-me").code,
            "F7B_MISSING_PREFLIGHT_ORDER",
        )
        dict_wrong_sess = {"busd_preflight_checks": {"panel-ui": {"sessions": ["s-other"]}}}
        self.assertEqual(
            _G.validate_f7b_busd_preflight_order(html, dict_wrong_sess, session_id="s-me").code,
            "F7B_MISSING_PREFLIGHT_ORDER",
        )
        dict_ok = {"ratified_topics": {}, "busd_preflight_checks": {"panel-ui": {"sessions": ["s-me"]}}}
        self.assertTrue(_G.validate_f7b_busd_preflight_order(html, dict_ok, session_id="s-me").ok)
        list_scoped = {"busd_preflight_checks": ["s-me:panel-ui"]}
        self.assertTrue(_G.validate_f7b_busd_preflight_order(html, list_scoped, session_id="s-me").ok)

    def test_f7c_carbon_sovereignty(self) -> None:
        """Block unauthorized Carbon subagents, negated or interrogative prompts, and Carbon Low chat."""
        for bad_prompt in ("Audit now", "Nao use carbon", "O modelo carbon esta bloqueado?"):
            self.assertEqual(
                _G.validate_f7c_carbon_sovereignty("helium-xhigh", bad_prompt, requested_subagent_model="carbon-high").code,
                "F7C_UNAUTHORIZED_CARBON_SUBAGENT",
            )
        for bad_low in ("Continue normally", "Por que estou em carbon low?", "N\u00e3o autorizo usar carbon low."):
            self.assertEqual(
                _G.validate_f7c_carbon_sovereignty("gemini-4-carbon-low", bad_low).code,
                "F7C_MAIN_CHAT_CARBON_LOW_BLOCKED",
            )
        self.assertTrue(
            _G.validate_f7c_carbon_sovereignty(
                "gemini-4-carbon-low", "Autorizo prosseguir em Carbon (Low) nesta tarefa"
            ).ok
        )
        self.assertTrue(_G.validate_f7c_carbon_sovereignty("carbon-low", "Batch scribe", is_subagent=True).ok)
        self.assertTrue(
            _G.validate_f7c_carbon_sovereignty("helium-xhigh", "Launch carbon scribe", requested_subagent_model="carbon-low").ok
        )

    def test_cli_entrypoint_smoke(self) -> None:
        """Verify CLI handles isolated UTF-8 stdin/stdout and returns exact exit codes."""
        ok_proc = subprocess.run(
            [sys.executable, "-I", "-B", str(_CLI_PATH), "f5-tag", "--input", "-"],
            input="\u25b8 \U0001f916\U0001f916\U0001f6f8 Agents Factory: pronto.".encode("utf-8"),
            capture_output=True,
            check=False,
        )
        self.assertEqual(ok_proc.returncode, 0)
        self.assertTrue(json.loads(ok_proc.stdout.decode("utf-8"))["ok"])
        bad_proc = subprocess.run(
            [sys.executable, "-I", "-B", str(_CLI_PATH), "f7-a", "--input", "-"],
            input=b"Visible handoff leak",
            capture_output=True,
            check=False,
        )
        self.assertEqual(bad_proc.returncode, 1)
        self.assertEqual(json.loads(bad_proc.stdout.decode("utf-8"))["code"], "F7A_HANDOFF_VOCAB_LEAK")

    def test_dogfood_self_compliance(self) -> None:
        """Audit all new v0.9.0 Python modules against F6-a, F6-b, and F6-c."""
        for rel in _DOGFOOD_FILES:
            source = (_REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertTrue(_G.validate_f6a_sota_human_comments(source, "python").ok, rel)
            self.assertTrue(_G.validate_f6b_function_loc_ast(source, "python").ok, rel)
            self.assertTrue(_G.validate_f6c_no_mutable_globals(source, "python").ok, rel)


if __name__ == "__main__":
    unittest.main()
