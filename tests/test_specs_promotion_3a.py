"""Hermetic unit tests for Mechanism 3A specs-promote, verifier, and receipts.

Purpose: Verify PBKDF2 init/check, agent blocking, atomic promotion/unlink,
amendment chaining, tamper/traversal/TOCTOU blocks, TTY, and CLI dispatch.
Boundary: Offline stdlib unittest in TemporaryDirectory with injected readers.
Invariants: Immutable globals, <=50 AST LOC/fn, zero GUI or profile writes.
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
from unittest import mock

_REPO_ROOT: Final[Path] = Path(__file__).resolve().parent.parent
_SG_DIR: Final[Path] = _REPO_ROOT / "spec_governor"


def _load(name: str, filename: str) -> Any:
    """Load a spec_governor module by path safely under isolated mode."""
    target = _SG_DIR / filename
    spec = importlib.util.spec_from_file_location(name, target)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load {str(target)}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


_Q: Final[Any] = _load("spec_governor.specs_quarantine", "specs_quarantine.py")
_PW: Final[Any] = _load("spec_governor.specs_password_3a", "specs_password_3a.py")
_RC: Final[Any] = _load("spec_governor.specs_receipt", "specs_receipt.py")
_PR: Final[Any] = _load("spec_governor.specs_promotion", "specs_promotion.py")
_CLI: Final[Any] = _load("spec_governor.smaf_specs", "smaf_specs.py")


class TestSpecsPromotionMechanism3A(unittest.TestCase):
    """Verify end-to-end Mechanism 3A safety and auditability guarantees."""

    def _init_repo_and_verifier(self, root: Path, secret: str) -> tuple[Path, Path]:
        repo, verifier = root / "repo", root / "vault" / "promoter_verifier.json"
        (repo / "specs" / "drafts").mkdir(parents=True)
        reader = lambda _t, _c, cf: (secret, secret) if cf else secret
        rc, out = _PR.promote_payload(
            repo, ["--init-password", "--verifier", str(verifier)], password_reader=reader, env={}
        )
        self.assertEqual((rc, out["code"]), (0, "VERIFIER_INITIALIZED"))
        self.assertTrue(verifier.is_file())
        return repo, verifier

    def test_init_and_promote_removes_draft_and_writes_valid_receipt(self) -> None:
        """Valid password promotes atomically, removes -DRAFT, and passes checks."""
        with tempfile.TemporaryDirectory() as td:
            repo, verifier = self._init_repo_and_verifier(Path(td), "SovereignPass123!")
            draft = repo / "specs" / "drafts" / "auth-DRAFT.md"
            draft.write_bytes(b"# Auth Contract v1\n")
            reader = lambda _t, _c, cf: "SovereignPass123!"
            rc, out = _PR.promote_payload(
                repo, ["specs/drafts/auth-DRAFT.md", "--verifier", str(verifier)], password_reader=reader, env={}
            )
            self.assertEqual((rc, out["code"]), (0, "PROMOTED"))
            self.assertFalse(draft.exists())
            promoted = repo / "specs" / "auth.md"
            receipt = repo / "specs" / "auth.receipt.json"
            self.assertTrue(promoted.is_file() and receipt.is_file())
            self.assertTrue(_Q.validate_receipt_3a(receipt.read_bytes())[0])
            self.assertTrue(_Q.check_quarantine_wall(repo)["ok"])
            self.assertTrue(_RC.verify_receipt_against_disk(repo, receipt)[0])

    def test_wrong_password_rejects_without_mutating_repo(self) -> None:
        """Wrong password fails closed leaving draft intact and no destination."""
        with tempfile.TemporaryDirectory() as td:
            repo, verifier = self._init_repo_and_verifier(Path(td), "CorrectHorse99!")
            draft = repo / "specs" / "drafts" / "pay-DRAFT.md"
            draft.write_bytes(b"# Pay Draft\n")
            rc, out = _PR.promote_payload(
                repo, ["specs/drafts/pay-DRAFT.md", "--verifier", str(verifier)],
                password_reader=lambda _t, _c, _cf: "WrongPass!", env={},
            )
            self.assertEqual((rc, out["code"]), (1, "INVALID_PASSWORD"))
            self.assertTrue(draft.is_file())
            self.assertFalse((repo / "specs" / "pay.md").exists())
            self.assertFalse((repo / "specs" / "pay.receipt.json").exists())

    def test_agent_environment_blocked_via_api_and_dispatcher(self) -> None:
        """Agent/CI environment variables always return AGENT_PROMOTION_FORBIDDEN."""
        with tempfile.TemporaryDirectory() as td:
            repo, verifier = self._init_repo_and_verifier(Path(td), "HumanOnly2026!")
            (repo / "specs" / "drafts" / "api-DRAFT.md").write_bytes(b"# API\n")
            for key, val in (
                ("ANTIGRAVITY_LS_ADDRESS", "1"), ("ANTIGRAVITY_AGENT", "1"), ("ANTIGRAVITY_CONVERSATION_ID", "abc"),
                ("CODEX_SANDBOX", "1"), ("CODEX_THREAD_ID", "t1"), ("KIMI_SESSION_ID", "k1"),
                ("MUSE_AGENT", "1"), ("CLAUDE_CODE_ENTRYPOINT", "cli"), ("CI", "true"),
            ):
                rc, out = _PR.promote_payload(
                    repo, ["specs/drafts/api-DRAFT.md", "--verifier", str(verifier)],
                    password_reader=lambda _t, _c, _cf: "HumanOnly2026!", env={key: val},
                )
                self.assertEqual((rc, out["code"]), (2, "AGENT_PROMOTION_FORBIDDEN"), key)
            static_human_env = {
                "CODEX_HOME": str(Path(td) / ".codex"),
                "KIMI_SHELL_PATH": str(Path(td) / "bin" / "bash"),
                "KIMI_HOME": str(Path(td) / ".kimi"),
                "MUSE_CONFIG_DIR": str(Path(td) / ".muse"),
                "CLAUDE_CODE_EXECUTABLE": str(Path(td) / "bin" / "claude"),
                "CLAUDE_CODE_GIT_BASH_PATH": str(Path(td) / "bin" / "bash"),
                "SMARD_MODELS_ROOT": str(Path(td) / "models"),
            }
            self.assertEqual(_PW.detect_agent_environment(static_human_env), ())
            rc_ok, out_ok = _PR.promote_payload(
                repo, ["--init-password", "--verifier", str(verifier)],
                password_reader=lambda _t, _c, cf: ("HumanOnly2026!", "HumanOnly2026!") if cf else "HumanOnly2026!",
                env=static_human_env,
            )
            self.assertEqual((rc_ok, out_ok["code"]), (0, "VERIFIER_INITIALIZED"))
            with mock.patch.dict("os.environ", {"ANTIGRAVITY_LS_ADDRESS": "1"}, clear=False):
                d_rc, d_out = _CLI.dispatch_command("specs-promote", repo, extra_args=["specs/drafts/api-DRAFT.md"])
            self.assertEqual((d_rc, d_out["code"]), (2, "AGENT_PROMOTION_FORBIDDEN"))
            fake_docs = mock.Mock(run_help=mock.Mock(return_value=7))
            fake_prom = mock.Mock(run_promote=mock.Mock(return_value=5))
            with mock.patch.dict("sys.modules", {"spec_governor.specs_menu_docs": fake_docs, "spec_governor.specs_promotion": fake_prom}):
                with mock.patch.object(_CLI, "_write_json") as emit:
                    self.assertEqual(_CLI.main(["specs-help", "--repo-root", str(repo), "--flag"]), 7)
                    self.assertEqual(_CLI.main(["specs-promote", "--repo-root", str(repo), "x-DRAFT.md"]), 5)
                    emit.assert_not_called()
            fake_docs.run_help.assert_called_once_with(repo.resolve(), ["--flag"])
            fake_prom.run_promote.assert_called_once_with(repo.resolve(), ["x-DRAFT.md"])

    def test_amendment_chains_prev_receipt_sha256_and_detects_tamper(self) -> None:
        """Second promotion links prev_receipt_sha256 and 1-byte edit fails verify."""
        with tempfile.TemporaryDirectory() as td:
            repo, verifier = self._init_repo_and_verifier(Path(td), "ChainSecret88!")
            reader = lambda _t, _c, _cf: "ChainSecret88!"
            (repo / "specs" / "drafts" / "core-DRAFT.md").write_bytes(b"# Core v1\n")
            rc1, _ = _PR.promote_payload(
                repo, ["specs/drafts/core-DRAFT.md", "--verifier", str(verifier)], password_reader=reader, env={}
            )
            self.assertEqual(rc1, 0)
            rcpt_path = repo / "specs" / "core.receipt.json"
            first_sha = hashlib.sha256(rcpt_path.read_bytes()).hexdigest()
            (repo / "specs" / "drafts" / "core-DRAFT.md").write_bytes(b"# Core v2\n")
            rc2, out2 = _PR.promote_payload(
                repo, ["specs/drafts/core-DRAFT.md", "--verifier", str(verifier)], password_reader=reader, env={}
            )
            self.assertEqual((rc2, out2["prev_receipt_sha256"]), (0, first_sha))
            self.assertTrue(_RC.verify_receipt_against_disk(repo, rcpt_path)[0])
            (repo / "specs" / "core.md").write_bytes(b"# Core vX\n")
            self.assertFalse(_RC.verify_receipt_against_disk(repo, rcpt_path)[0])
            (repo / "specs" / "drafts" / "core-DRAFT.md").write_bytes(b"# Core v3\n")
            rc3, out3 = _PR.promote_payload(
                repo, ["specs/drafts/core-DRAFT.md", "--verifier", str(verifier)], password_reader=reader, env={}
            )
            self.assertEqual((rc3, out3["code"]), (1, "AMENDMENT_INVALID_EXISTING_RECEIPT"))

    def test_tty_fallback_vs_missing_display_and_tty(self) -> None:
        """TTY mode records interactive-terminal; no display and no TTY blocks."""
        with tempfile.TemporaryDirectory() as td:
            repo, verifier = self._init_repo_and_verifier(Path(td), "TtySecret777!")
            (repo / "specs" / "drafts" / "tty-DRAFT.md").write_bytes(b"# TTY\n")
            rc, out = _PR.promote_payload(
                repo, ["specs/drafts/tty-DRAFT.md", "--verifier", str(verifier), "--tty"],
                password_reader=lambda _t, _c, _cf: "TtySecret777!", env={},
            )
            self.assertEqual((rc, out["mode"]), (0, "interactive-terminal"))
            with mock.patch.object(_PW, "_has_human_tty", return_value=False):
                ok, _, reason = _PW.verify_human_password(
                    verifier, prompt_context="x", mode="tty", password_reader=None, env={"SMARD_NO_GUI": "1"}
                )
            self.assertFalse(ok)
            self.assertIn("AGENT_PROMOTION_FORBIDDEN", reason)

    def test_security_regressions_traversal_amend_verifier_toctou(self) -> None:
        """Block --dest traversal, non-DRAFT source, dirty amend, weak verifier, TOCTOU."""
        with tempfile.TemporaryDirectory() as td:
            repo, verifier = self._init_repo_and_verifier(Path(td), "StrongPass42!")
            reader = lambda _t, _c, _cf: "StrongPass42!"
            (repo / "specs" / "drafts" / "a-DRAFT.md").write_bytes(b"# A\n")
            rc, _ = _PR.promote_payload(repo, ["specs/drafts/a-DRAFT.md", "--dest", "specs/../scripts/evil.py", "--verifier", str(verifier)], password_reader=reader, env={})
            self.assertEqual(rc, 1)
            self.assertFalse((repo / "scripts" / "evil.py").exists())
            non_draft = repo / "README.md"
            non_draft.write_bytes(b"keep")
            rc_src, _ = _PR.promote_payload(repo, ["README.md", "--dest", "specs/ok.md", "--verifier", str(verifier)], password_reader=reader, env={})
            self.assertEqual((rc_src, non_draft.is_file()), (1, True))
            (repo / "specs" / "dirty.md").write_bytes(b"# raw\n")
            rc_miss, out_miss = _PR.promote_payload(repo, ["specs/drafts/a-DRAFT.md", "--dest", "specs/dirty.md", "--verifier", str(verifier)], password_reader=reader, env={})
            self.assertEqual((rc_miss, out_miss["code"]), (1, "AMENDMENT_MISSING_RECEIPT"))
            (repo / "specs" / "dirty.receipt.json").write_bytes(b"GARBAGE-NOT-JSON")
            rc_bad, out_bad = _PR.promote_payload(repo, ["specs/drafts/a-DRAFT.md", "--dest", "specs/dirty.md", "--verifier", str(verifier)], password_reader=reader, env={})
            self.assertEqual((rc_bad, out_bad["code"]), (1, "AMENDMENT_INVALID_EXISTING_RECEIPT"))
            bad_v = Path(td) / "weak.json"
            for raw in ('{"kdf":"pbkdf2-hmac-sha256","iterations":1,"salt_hex":"00","derived_hex":"00"}', '{"kdf":"pbkdf2-hmac-sha256"}'):
                bad_v.write_text(raw, encoding="utf-8")
                self.assertEqual(_PW.verify_human_password(bad_v, env={})[2], "INVALID_VERIFIER")
            draft = repo / "specs" / "drafts" / "race-DRAFT.md"
            draft.write_bytes(b"# v1\n")
            def racy(_t: str, _c: str, _cf: bool) -> str:
                draft.write_bytes(b"# mutated\n")
                return "StrongPass42!"
            rc_t, out_t = _PR.promote_payload(repo, ["specs/drafts/race-DRAFT.md", "--verifier", str(verifier)], password_reader=racy, env={})
            self.assertEqual((rc_t, out_t["code"], draft.is_file()), (1, "DRAFT_MODIFIED_CONCURRENTLY", True))

class _FakeWidget:
    """Headless mock widget capturing Tkinter configuration and focus state."""

    def __init__(self, **kw: Any) -> None:
        self.kw: dict[str, Any] = dict(kw)
        self.val: str = ""
        self.focused: bool = False

    def pack(self, **_kw: Any) -> None: ...
    def configure(self, **kw: Any) -> None: self.kw.update(kw)
    def get(self) -> str: return self.val
    def focus_set(self) -> None: self.focused = True
    def focus_force(self) -> None: self.focused = True


class _FakeTkRoot(_FakeWidget):
    """Headless mock Tk root driving validation and show/hide assertions."""

    def __init__(self, state: dict[str, Any]) -> None:
        super().__init__()
        self._st = state

    def title(self, _t: str) -> None: ...
    def resizable(self, _a: bool, _b: bool) -> None: ...
    def bind(self, seq: str, fn: Any) -> None: self._st["binds"][seq] = fn
    def update_idletasks(self) -> None: ...
    def winfo_reqwidth(self) -> int: return 540
    def winfo_reqheight(self) -> int: return 300
    def winfo_screenwidth(self) -> int: return 1920
    def winfo_screenheight(self) -> int: return 1080
    def geometry(self, _g: str) -> None: ...
    def deiconify(self) -> None: ...
    def lift(self) -> None: ...
    def attributes(self, *_a: Any) -> None: ...
    def grab_set(self) -> None: ...
    def focus_get(self) -> Any: return self._st["entries"][0]
    def destroy(self) -> None: self._st["destroyed"] = True

    def mainloop(self) -> None:
        btns, ents, lbls = self._st["buttons"], self._st["entries"], self._st["labels"]
        btns["Confirmar"].kw["command"]()
        assert not self._st["destroyed"] and "AVISO:" in lbls[-1].kw["text"]
        btns["Mostrar senha"].kw["command"]()
        assert ents[0].kw["show"] == "" and ents[1].kw["show"] == ""
        assert btns["Mostrar senha"].kw["text"] == "Ocultar senha"
        btns["Mostrar senha"].kw["command"]()
        assert ents[0].kw["show"] == "*" and ents[1].kw["show"] == "*"
        ents[0].val, ents[1].val = "SovereignPass9!", "SovereignPass9!"
        btns["Confirmar"].kw["command"]()
        assert self._st["destroyed"]


class TestSpecsDialogAndFallback(unittest.TestCase):
    """Verify headless dialog visual warnings, show/hide toggle, and GUI error logging."""

    def test_dialog_visual_validation_show_password_and_explicit_gui_fallback(self) -> None:
        """Dialog rejects empty/short/mismatch in-place, toggles visibility, logs GUI error."""
        self.assertIn("AVISO:", _PW._validate_dialog_input("", "", confirm=True))
        self.assertIn("8 caracteres", _PW._validate_dialog_input("1234567", "1234567", confirm=True))
        self.assertIn("Confirmar senha", _PW._validate_dialog_input("Sovereign1!", "", confirm=True))
        self.assertIn("não coincidem", _PW._validate_dialog_input("Sovereign1!", "Sovereign2!", confirm=True))
        self.assertEqual(_PW._validate_dialog_input("Sovereign1!", "Sovereign1!", confirm=True), "")
        self.assertIn("AVISO:", _PW._validate_dialog_input("", "", confirm=False))
        state: dict[str, Any] = {"entries": [], "buttons": {}, "labels": [], "binds": {}, "destroyed": False}
        fake_tk = mock.Mock()
        fake_tk.Tk.side_effect = lambda: _FakeTkRoot(state)
        fake_tk.Frame.side_effect = lambda _p, **kw: _FakeWidget(**kw)
        fake_tk.Label.side_effect = lambda _p, **kw: (state["labels"].append(_FakeWidget(**kw)) or state["labels"][-1])
        fake_tk.Entry.side_effect = lambda _p, **kw: (state["entries"].append(_FakeWidget(**kw)) or state["entries"][-1])
        fake_tk.Button.side_effect = lambda _p, **kw: state["buttons"].setdefault(kw["text"], _FakeWidget(**kw))
        with mock.patch.dict("sys.modules", {"tkinter": fake_tk}):
            ans = _PW._open_tk_prompt("Teste", "Contexto", confirm=True)
        self.assertEqual(ans, ("SovereignPass9!", "SovereignPass9!"))
        self.assertIn("<KP_Enter>", state["binds"])
        err_buf = mock.Mock()
        with mock.patch.object(_PW, "_open_tk_prompt", side_effect=RuntimeError("no display")):
            with mock.patch.object(_PW, "_has_human_tty", return_value=False):
                with mock.patch.object(_PW.sys, "stderr", err_buf):
                    with self.assertRaises(PermissionError):
                        _PW._prompt_secret("T", "C", confirm=True, mode="auto", env={"DISPLAY": ":0"}, password_reader=None)
        written = "".join(c.args[0] for c in err_buf.write.call_args_list)
        self.assertIn("Janela gráfica falhou (RuntimeError: no display)", written)


if __name__ == "__main__":
    unittest.main()
