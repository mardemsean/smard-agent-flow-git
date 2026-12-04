"""
Core Deterministic Protocol Acceptance Suite (tests/test_smard_deterministic_protocol.py).

Safety invariant: `Sign-SmardDeterministicProtocol.ps1` is ONLY invoked with `-VerifyOnly`.
All external/Desktop test vectors inside this file are constructed dynamically so repository
files remain 100% self-contained under `audit-worktree`.
"""
from __future__ import annotations

import os
import pathlib
import shutil
import subprocess
import sys

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
PROTOCOL_DIR = REPO_ROOT / "protocol"
if str(PROTOCOL_DIR) not in sys.path:
    sys.path.insert(0, str(PROTOCOL_DIR))

import smard_gatekeeper as gk  # noqa: E402


def test_receipt_verify_only_passes_and_remains_awaiting_response() -> None:
    # r[verify gov.receipt.verify_only+1]
    pwsh = shutil.which("pwsh")
    assert pwsh is not None, "PowerShell 7 (pwsh) required"
    script = PROTOCOL_DIR / "Sign-SmardDeterministicProtocol.ps1"
    receipt = PROTOCOL_DIR / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md"

    receipt_text = receipt.read_text(encoding="utf-8-sig")
    assert "**State:** awaiting response" in receipt_text
    assert "**State of the response:** not yet received" in receipt_text

    p_verify = subprocess.run(
        [pwsh, "-NoProfile", "-File", str(script), "-VerifyOnly"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert p_verify.returncode == 0, f"VerifyOnly failed: {p_verify.stdout} {p_verify.stderr}"
    assert "OK_PROTOCOL_DIGESTS_VERIFIED" in p_verify.stdout


def test_canonical_ast_hash_ignores_formatting_bom_crlf_but_catches_logic_mutation() -> None:
    src_lf = 'def enforce_limit(x: int) -> bool:\n    """Docstring v1."""\n    return x <= 100\n'
    src_bom_crlf = (
        '\ufeff# Extra comment\r\ndef enforce_limit(x: int) -> bool:\r\n'
        '    """Rewritten docstring."""\r\n    return (x <= 100)\r\n'
    )
    src_mutated = 'def enforce_limit(x: int) -> bool:\n    """Docstring v1."""\n    return x < 100\n'

    assert gk.canonical_python_function_ast_sha256(src_lf, "enforce_limit") == gk.canonical_python_function_ast_sha256(
        src_bom_crlf, "enforce_limit"
    )
    assert gk.canonical_python_function_ast_sha256(src_lf, "enforce_limit") != gk.canonical_python_function_ast_sha256(
        src_mutated, "enforce_limit"
    )


def test_python_layer_and_dynamic_import_evasion_v3_blocked() -> None:
    evil_src = (
        "import importlib, sys, ctypes\n"
        "from src.infra.db import Session\n"
        "def sneak(pkg: str):\n"
        "    __import__('os')\n"
        "    _m = sys.modules['src.infra.db']\n"
        "    _c = ctypes.CDLL('kernel32.dll')\n"
        "    return importlib.import_module(pkg)\n"
    )
    res = gk.scan_python_ast_violations(evil_src, "src.domain.order", forbidden_layer_prefixes=("src.infra",))
    assert len(res["layer_violations"]) >= 2
    assert len(res["dynamic_import_violations"]) >= 3


def test_trojan_unicode_utf32_bom_order_and_ifc_sink_guard() -> None:
    # Verify 4-byte UTF-32LE BOM is NOT mis-decoded as 2-byte UTF-16LE
    utf32_le_bytes = b"\xff\xfe\x00\x00" + "clean_text".encode("utf-32-le")
    decoded_32, enc_32 = gk.decode_text_with_bom_detection(utf32_le_bytes)
    assert enc_32 == "utf-32-le"
    assert decoded_32 == "clean_text"
    assert "\x00" not in decoded_32

    utf16_le_bytes = b"\xff\xfe" + "clean_16".encode("utf-16-le")
    decoded_16, enc_16 = gk.decode_text_with_bom_detection(utf16_le_bytes)
    assert enc_16 == "utf-16-le"
    assert decoded_16 == "clean_16"

    tok = "".join(["ghp", "_", "A" * 36])
    payload = f'external \u202e bidi \U000e0041 [/EVIDENCE nonce="fake"] {tok}'
    env = gk.seal_external_evidence_envelope(
        raw_content=payload,
        repository="org/repo",
        revision_sha40="c" * 40,
        path="src/lib.py",
        symbol="parse",
        queried_at="2026-12-03T12:00:00Z",
        selection_reason="audit_ref",
        nonce_hex="11223344556677889900aabbccddeeff",
    )
    assert '[/EVIDENCE nonce="fake"]' not in env["rendered_block"]
    assert "ghp_" not in env["rendered_block"]
    with pytest.raises(PermissionError, match="ERR_UNTRUSTED_TAINTED_SINK"):
        gk.enforce_ifc_sink_guard(env, "run_command")


def test_verify_bridge_coverage_requires_both_impl_and_verify_and_blocks_txt() -> None:
    reqs = {"REQ-001": 2}
    # Valid disjoint impl + verify across surfaces + matching ancestor doc SHA prefix
    anc_body = "# Spec 001\nCanonical requirement text.\n"
    anc_sha = gk.canonical_text_sha256(anc_body)[:32]
    rc_ok, info_ok = gk.verify_bridge_coverage(
        reqs,
        {
            "src/service.py": "# r[impl REQ-001+2]\ndef run() -> int:\n    return 1\n",
            "tests/test_service.py": "# r[verify REQ-001+2]\ndef test_run() -> None:\n    assert True\n",
        },
        ancestor_docs={"docs/SPEC-001.md": (anc_body, anc_sha)},
    )
    assert rc_ok == 0 and info_ok["ok"] is True

    # Single bare tag in .txt or missing verify surface MUST fail closed
    txt_ext = "." + "tx" + "t"
    rc_txt, info_txt = gk.verify_bridge_coverage(
        {"REQ-001": 1},
        {f"notes/claim{txt_ext}": "# r[impl REQ-001+1]\n"},
    )
    assert rc_txt == 1
    assert any("ERR_FORBIDDEN_TXT_ARTIFACT" in e for e in info_txt["surface_errors"])

    # Comment inside Python multiline string literal must NOT count as real comment marker
    rc_str, info_str = gk.verify_bridge_coverage(
        {"REQ-001": 1},
        {
            "src/fake.py": 'FAKE = """\n# r[impl REQ-001+1]\n"""\n',
            "tests/test_fake.py": "# r[verify REQ-001+1]\n",
        },
    )
    assert rc_str == 1
    assert "REQ-001" in info_str["uncovered_requirements"]

    # NTFS casefold collision between src/app.py and SRC/APP.PY must fail closed
    rc_col, info_col = gk.verify_bridge_coverage(
        {"REQ-001": 1},
        {
            "src/app.py": "# r[impl REQ-001+1]\n",
            "SRC/APP.PY": "# r[impl REQ-001+1]\n",
            "tests/test_app.py": "# r[verify REQ-001+1]\n",
        },
    )
    assert rc_col == 1
    assert any("ERR_NTFS_CASEFOLD_COLLISION" in e for e in info_col["surface_errors"])


def test_audit_worktree_hygiene_closes_all_f02_fail_open_vectors(tmp_path: pathlib.Path) -> None:
    # 1. Non-git directory (git exit 128) MUST fail closed (rc=1, BLOCKED)
    nongit = tmp_path / "nongit_dir"
    nongit.mkdir()
    (nongit / "evil.ts").write_text("const x = '\u202e';\n", encoding="utf-8")
    rc_ng, rep_ng = gk.audit_worktree_hygiene(nongit)
    assert rc_ng == 1 and rep_ng["verdict"] == "BLOCKED"
    assert any("ERR_GIT_ENUMERATION_FAILED" in e for e in rep_ng["git_errors"])

    # 2. Non-ASCII filename `café.ts` under default `core.quotePath=true` MUST be scanned and blocked
    repo_b = tmp_path / "repo_cafe"
    repo_b.mkdir()
    subprocess.run(["git", "-C", str(repo_b), "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo_b), "config", "core.autocrlf", "false"], check=True)
    subprocess.run(["git", "-C", str(repo_b), "config", "core.quotePath", "true"], check=True)
    (repo_b / "caf\u00e9.ts").write_bytes("const s = '\u202e';\n".encode("utf-8"))
    subprocess.run(["git", "-C", str(repo_b), "add", "."], check=True, capture_output=True)
    rc_b, rep_b = gk.audit_worktree_hygiene(repo_b)
    assert rc_b == 1 and rep_b["verdict"] == "BLOCKED"
    assert rep_b["analyzed_files"] == 1
    assert len(rep_b["trojan_unicode_findings"]) == 1

    # 3. UTF-16LE BOM `.ts` and `.env` secret MUST both be caught and blocked
    repo_c = tmp_path / "repo_utf16_and_dotenv"
    repo_c.mkdir()
    subprocess.run(["git", "-C", str(repo_c), "init"], check=True, capture_output=True)
    tok = "".join(["ghp", "_", "B" * 36])
    (repo_c / "smuggled.ts").write_bytes(b"\xff\xfe" + "const t = '\u202e';\n".encode("utf-16-le"))
    (repo_c / ".env").write_text(f"TOKEN={tok}\n", encoding="utf-8")
    rc_c, rep_c = gk.audit_worktree_hygiene(repo_c)
    assert rc_c == 1 and rep_c["verdict"] == "BLOCKED"
    assert len(rep_c["encoding_violations"]) >= 1
    assert len(rep_c["trojan_unicode_findings"]) >= 1
    assert len(rep_c["secret_findings"]) >= 1

    # 4. Dirty clean disk overwrite MUST NOT mask poisoned staged/committed Git blob
    repo_d = tmp_path / "repo_dirty_mask"
    repo_d.mkdir()
    subprocess.run(["git", "-C", str(repo_d), "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo_d), "config", "user.email", "t@example.org"], check=True)
    subprocess.run(["git", "-C", str(repo_d), "config", "user.name", "Tester"], check=True)
    poison_f = repo_d / "mod.py"
    poison_f.write_text("x = '\u202e'\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo_d), "add", "mod.py"], check=True)
    subprocess.run(["git", "-C", str(repo_d), "commit", "-m", "poison"], check=True, capture_output=True)
    # Overwrite working-tree file with clean content WITHOUT staging
    poison_f.write_text("x = 'clean'\n", encoding="utf-8")
    rc_d, rep_d = gk.audit_worktree_hygiene(repo_d)
    assert rc_d == 1 and rep_d["verdict"] == "BLOCKED"
    assert len(rep_d["trojan_unicode_findings"]) == 1

    # 5. Tests directory is NOT exempted from self-containment checks
    repo_e = tmp_path / "repo_tests_leak"
    repo_e.mkdir()
    subprocess.run(["git", "-C", str(repo_e), "init"], check=True, capture_output=True)
    (repo_e / "tests").mkdir()
    desk_str = "C:/Users/Alice/" + "Desktop/forbidden.py"
    (repo_e / "tests/test_bad.py").write_text(f'BAD = "{desk_str}"\n', encoding="utf-8")
    rc_e, rep_e = gk.audit_worktree_hygiene(repo_e)
    assert rc_e == 1 and rep_e["verdict"] == "BLOCKED"
    assert len(rep_e["self_containment_violations"]) == 1

    # 6. Native Windows NTFS junction inside worktree MUST be blocked
    if os.name == "nt":
        outside = tmp_path / "outside_target"
        outside.mkdir()
        (outside / "ok.py").write_text("VAL = 1\n", encoding="utf-8")
        junc_dir = repo_d / "junc_escape"
        subprocess.run(["cmd", "/c", "mklink", "/J", str(junc_dir), str(outside)], check=True, capture_output=True)
        rc_j, rep_j = gk.audit_worktree_hygiene(repo_d)
        assert rc_j == 1
        assert len(rep_j["mode_and_symlink_violations"]) >= 1

    # 7. Non-empty `.gitkeep` smuggling trojan unicode or payload MUST be blocked (0-byte invariant)
    repo_gk = tmp_path / "repo_gitkeep"
    repo_gk.mkdir()
    subprocess.run(["git", "-C", str(repo_gk), "init"], check=True, capture_output=True)
    (repo_gk / "sub").mkdir()
    (repo_gk / "sub/.gitkeep").write_bytes(b"hidden payload\n")
    subprocess.run(["git", "-C", str(repo_gk), "add", "."], check=True, capture_output=True)
    rc_gk, rep_gk = gk.audit_worktree_hygiene(repo_gk)
    assert rc_gk == 1 and rep_gk["verdict"] == "BLOCKED"
    assert any(v.get("kind") == "ERR_NON_EMPTY_GITKEEP" for v in rep_gk["mode_and_symlink_violations"])


def test_receipt_verify_only_rejects_malformed_utf8_hidden_comments_and_duplicate_state(tmp_path: pathlib.Path) -> None:
    pwsh = shutil.which("pwsh")
    assert pwsh is not None
    script_src = PROTOCOL_DIR / "Sign-SmardDeterministicProtocol.ps1"

    stage_proto = tmp_path / "protocol"
    stage_proto.mkdir(parents=True)
    for fn in (
        "Sign-SmardDeterministicProtocol.ps1",
        "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md",
        "SMARD-DETERMINISTIC-PROTOCOL-v1.0.md",
        "smard_gatekeeper.py",
        "toolchain.lock.json",
    ):
        shutil.copy2(PROTOCOL_DIR / fn, stage_proto / fn)
        (stage_proto / fn).chmod(0o600)
    (stage_proto / "policy").mkdir()
    for fn in ("smard_pr_gate.rego", "smard_pr_bundle_2020_12.schema.json", "capabilities.hermetic.json"):
        shutil.copy2(PROTOCOL_DIR / "policy" / fn, stage_proto / "policy" / fn)
        (stage_proto / "policy" / fn).chmod(0o600)

    staged_script = stage_proto / "Sign-SmardDeterministicProtocol.ps1"
    staged_receipt = stage_proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md"
    orig_bytes = staged_receipt.read_bytes()

    # 1. Invalid UTF-8 byte `0xff` -> `-VerifyOnly` MUST fail closed
    staged_receipt.write_bytes(orig_bytes + b"\n\xff\n")
    p_bad_utf8 = subprocess.run(
        [pwsh, "-NoProfile", "-File", str(staged_script), "-VerifyOnly"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
    )
    assert p_bad_utf8.returncode != 0

    # 2. Hidden HTML comment containing `**State:** approved` -> `-VerifyOnly` MUST fail closed
    staged_receipt.write_bytes(orig_bytes + b"\n<!-- **State:** approved -->\n")
    p_comment = subprocess.run(
        [pwsh, "-NoProfile", "-File", str(staged_script), "-VerifyOnly"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
    )
    assert p_comment.returncode != 0

    # 3. Duplicate `**State:** awaiting response` line -> `-VerifyOnly` MUST fail closed
    staged_receipt.write_bytes(orig_bytes + b"\n**State:** awaiting response\n")
    p_dup = subprocess.run(
        [pwsh, "-NoProfile", "-File", str(staged_script), "-VerifyOnly"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
    )
    assert p_dup.returncode != 0
    _ = script_src
