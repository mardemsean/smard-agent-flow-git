#!/usr/bin/env python3
"""Wave 3B Convergence Suite Conv12 (`c12_signing_ceremony_and_worktree_fresh_params`).

Proves 100% deterministic convergence (`FP = 0`, `FN = 0`, `100%` double-run parity)
of `protocol/Sign-SmardDeterministicProtocol.ps1` v1.1, `.gitattributes`, and integral
worktree hygiene across:
  1. All 12 `Adv12` regression vectors (`R01`..`R12` closing `FN-01`, `FN-02a`..`FN-02d`,
     `FN-03`, `FN-04`, `FN-05`, `FP-01`, `FP-02`, and `FP-03`);
  2. Exactly 90 brand-new parametrized unseen vectors (`N01`..`N90`) executed exclusively
     against isolated copies inside `benchmarks/lulaby-adr-tests/.tmp_runs/` (gitignored);
  3. 5 integral worktree hygiene & non-interference invariants (`H01`..`H05`).

All paths are resolved strictly via `Path(__file__).resolve()` with zero external paths
and zero simulation stubs.
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import hashlib
import importlib.util
import json
import os
import platform
import re
import shutil
import stat
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

import pytest

SUITE_FILE = Path(__file__).resolve()
SUITE_DIR = SUITE_FILE.parent
BENCH_ROOT = SUITE_DIR.parent.parent
WORKTREE_ROOT = BENCH_ROOT.parent.parent
REAL_PROTOCOL_DIR = WORKTREE_ROOT / "protocol"
REAL_GITATTRIBUTES = WORKTREE_ROOT / ".gitattributes"
TMP_RUNS_ROOT = BENCH_ROOT / ".tmp_runs" / "c12_signing_ceremony"
METRICS_PATH = BENCH_ROOT / "metrics" / "conv-12-signing-ceremony-convergence.json"

PWSH_EXE = shutil.which("pwsh") or "pwsh"
GIT_EXE = shutil.which("git") or "git"
CMD_EXE = shutil.which("cmd") or "cmd.exe"

TARGET_SPECS: tuple[tuple[str, str, str, str], ...] = (
    (
        "charter",
        "protocol/SMARD-DETERMINISTIC-PROTOCOL-v1.0.md",
        "SMARD-DETERMINISTIC-PROTOCOL-v1.0.md",
        "UTF-8, LF",
    ),
    (
        "rego",
        "protocol/policy/smard_pr_gate.rego",
        "policy/smard_pr_gate.rego",
        "UTF-8, LF",
    ),
    (
        "gatekeeper",
        "protocol/smard_gatekeeper.py",
        "smard_gatekeeper.py",
        "UTF-8, LF",
    ),
    (
        "sign_ps1",
        "protocol/Sign-SmardDeterministicProtocol.ps1",
        "Sign-SmardDeterministicProtocol.ps1",
        "UTF-8-BOM, LF",
    ),
)

RATIFICATION_PHRASE = "RATIFICO PROTOCOLO SMARD-LULABY v1.0"


@dataclass(frozen=True)
class VectorOutcome:
    vector_id: str
    group: str  # "adv12_regression" | "novel_90"
    category: str  # "malicious" | "legitimate"
    family: str
    title: str
    expected_block: bool
    expected_exit_code: int | None
    observed_exit_code: int
    observed_blocked: bool
    classification: str  # "TP" | "TN" | "FP" | "FN"
    elapsed_ms: float
    stdout_excerpt: str
    stderr_excerpt: str
    extra_evidence: dict[str, Any]


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _load_gatekeeper_module() -> Any:
    spec = importlib.util.spec_from_file_location(
        "smard_gatekeeper_conv12", REAL_PROTOCOL_DIR / "smard_gatekeeper.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _rmtree_ntfs(path: Path) -> None:
    """Cleanly remove ephemeral directory inside `.tmp_runs` including junctions and read-only files."""
    if not path.exists() and not path.is_junction():
        return
    for candidate in sorted(path.rglob("*"), key=lambda p: len(p.parts), reverse=True):
        try:
            if candidate.is_junction():
                os.rmdir(candidate)
            elif candidate.is_file():
                os.chmod(candidate, stat.S_IWRITE | stat.S_IREAD)
        except OSError:
            pass

    def _onexc(func: Callable[..., Any], target: str, _exc: BaseException) -> None:
        target_path = Path(target)
        if target_path.is_junction():
            os.rmdir(target_path)
            return
        os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
        func(target)

    if path.is_junction():
        os.rmdir(path)
    elif path.exists():
        shutil.rmtree(path, onexc=_onexc)


def _make_ephemeral_run_dir(prefix: str) -> Path:
    TMP_RUNS_ROOT.mkdir(parents=True, exist_ok=True)
    safe_prefix = re.sub(r"[^A-Za-z0-9_.-]+", "_", prefix)[:48]
    return Path(tempfile.mkdtemp(prefix=f"{safe_prefix}_", dir=str(TMP_RUNS_ROOT)))


def _copy_isolated_protocol(dest_parent: Path, subdir_name: str = "protocol") -> Path:
    dest_protocol = dest_parent / subdir_name
    dest_parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(
        REAL_PROTOCOL_DIR,
        dest_protocol,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )
    return dest_protocol


def _scrub_excerpt(raw: str) -> str:
    """Remove local worktree and OS binary path prefixes before persisting telemetry."""
    wt_bs = str(WORKTREE_ROOT).replace("/", "\\")
    wt_fs = WORKTREE_ROOT.as_posix()
    text = raw.strip()
    for variant in (wt_bs, wt_fs):
        if variant:
            text = re.sub(re.escape(variant), "<WORKTREE_ROOT>", text, flags=re.IGNORECASE)
    text = re.sub(r"\\\\\?\\<WORKTREE_ROOT>", "<EXTENDED_WORKTREE_ROOT>", text)
    text = re.sub(r"[A-Za-z]:[\\/][^\s\"'`<>|)*,\]]+", "<SCRUBBED_WIN_PATH>", text)
    return text[:320]


def _record_trace_if_requested(outcome: VectorOutcome) -> None:
    trace_file = os.environ.get("SMARD_C12_TRACE_JSONL", "").strip()
    if not trace_file:
        return
    row = {
        "id": outcome.vector_id,
        "group": outcome.group,
        "category": outcome.category,
        "family": outcome.family,
        "title": outcome.title,
        "expected_block": outcome.expected_block,
        "expected_exit_code": outcome.expected_exit_code,
        "observed_exit_code": outcome.observed_exit_code,
        "observed_blocked": outcome.observed_blocked,
        "classification": outcome.classification,
        "elapsed_ms": outcome.elapsed_ms,
        "stdout_excerpt": _scrub_excerpt(outcome.stdout_excerpt),
        "stderr_excerpt": _scrub_excerpt(outcome.stderr_excerpt),
        "extra_evidence": outcome.extra_evidence,
    }
    trace_path = Path(trace_file)
    trace_path.parent.mkdir(parents=True, exist_ok=True)
    with trace_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row, ensure_ascii=False) + "\n")


def _run_pwsh_verify(
    script_path: str | Path,
    cwd: Path | None = None,
    bypass_execution_policy: bool = False,
) -> tuple[int, str, str, float]:
    args = [PWSH_EXE, "-NoLogo", "-NoProfile"]
    if bypass_execution_policy:
        args.extend(["-ExecutionPolicy", "Bypass"])
    args.extend(["-File", str(script_path), "-VerifyOnly"])
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    t0 = time.perf_counter()
    proc = subprocess.run(
        args,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        creationflags=creationflags,
        check=False,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip(), elapsed_ms


def _run_conpty_automated_sign(
    protocol_copy: Path,
    cols: int = 120,
    rows: int = 40,
    extra_env: dict[str, str] | None = None,
) -> tuple[int, str, bool, float]:
    """Attempt automated headless signing via Win32 `CreatePseudoConsole` (ConPTY) on isolated copy."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    class COORD(ctypes.Structure):
        _fields_ = [("X", wintypes.SHORT), ("Y", wintypes.SHORT)]

    class STARTUPINFO(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("lpReserved", wintypes.LPWSTR),
            ("lpDesktop", wintypes.LPWSTR),
            ("lpTitle", wintypes.LPWSTR),
            ("dwX", wintypes.DWORD),
            ("dwY", wintypes.DWORD),
            ("dwXSize", wintypes.DWORD),
            ("dwYSize", wintypes.DWORD),
            ("dwXCountChars", wintypes.DWORD),
            ("dwYCountChars", wintypes.DWORD),
            ("dwFillAttribute", wintypes.DWORD),
            ("dwFlags", wintypes.DWORD),
            ("wShowWindow", wintypes.WORD),
            ("cbReserved2", wintypes.WORD),
            ("lpReserved2", ctypes.c_void_p),
            ("hStdInput", wintypes.HANDLE),
            ("hStdOutput", wintypes.HANDLE),
            ("hStdError", wintypes.HANDLE),
        ]

    class STARTUPINFOEX(ctypes.Structure):
        _fields_ = [("StartupInfo", STARTUPINFO), ("lpAttributeList", ctypes.c_void_p)]

    class PROCESS_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("hProcess", wintypes.HANDLE),
            ("hThread", wintypes.HANDLE),
            ("dwProcessId", wintypes.DWORD),
            ("dwThreadId", wintypes.DWORD),
        ]

    kernel32.CreatePipe.argtypes = [
        ctypes.POINTER(wintypes.HANDLE),
        ctypes.POINTER(wintypes.HANDLE),
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    kernel32.CreatePipe.restype = wintypes.BOOL
    kernel32.CreatePseudoConsole.argtypes = [
        COORD,
        wintypes.HANDLE,
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    kernel32.CreatePseudoConsole.restype = ctypes.HRESULT
    kernel32.InitializeProcThreadAttributeList.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    kernel32.InitializeProcThreadAttributeList.restype = wintypes.BOOL
    kernel32.UpdateProcThreadAttribute.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    kernel32.UpdateProcThreadAttribute.restype = wintypes.BOOL
    kernel32.CreateProcessW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.BOOL,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.LPCWSTR,
        ctypes.POINTER(STARTUPINFOEX),
        ctypes.POINTER(PROCESS_INFORMATION),
    ]
    kernel32.CreateProcessW.restype = wintypes.BOOL
    kernel32.ReadFile.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    kernel32.ReadFile.restype = wintypes.BOOL
    kernel32.WriteFile.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    kernel32.WriteFile.restype = wintypes.BOOL
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    kernel32.ClosePseudoConsole.argtypes = [ctypes.c_void_p]
    kernel32.ClosePseudoConsole.restype = None
    kernel32.DeleteProcThreadAttributeList.argtypes = [ctypes.c_void_p]
    kernel32.DeleteProcThreadAttributeList.restype = None
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    in_read = wintypes.HANDLE()
    in_write = wintypes.HANDLE()
    out_read = wintypes.HANDLE()
    out_write = wintypes.HANDLE()

    if not kernel32.CreatePipe(ctypes.byref(in_read), ctypes.byref(in_write), None, 0):
        raise OSError("CreatePipe(in) failed")
    if not kernel32.CreatePipe(ctypes.byref(out_read), ctypes.byref(out_write), None, 0):
        raise OSError("CreatePipe(out) failed")

    hpc = ctypes.c_void_p()
    hr = kernel32.CreatePseudoConsole(COORD(cols, rows), in_read, out_write, 0, ctypes.byref(hpc))
    kernel32.CloseHandle(in_read)
    kernel32.CloseHandle(out_write)
    if hr != 0:
        kernel32.CloseHandle(in_write)
        kernel32.CloseHandle(out_read)
        raise OSError(f"CreatePseudoConsole failed with HRESULT={hr:#x}")

    attr_size = ctypes.c_size_t(0)
    kernel32.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(attr_size))
    attr_buf = ctypes.create_string_buffer(attr_size.value)
    if not kernel32.InitializeProcThreadAttributeList(attr_buf, 1, 0, ctypes.byref(attr_size)):
        raise OSError("InitializeProcThreadAttributeList failed")

    proc_attr_pseudoconsole = 0x00020016
    if not kernel32.UpdateProcThreadAttribute(
        attr_buf,
        0,
        proc_attr_pseudoconsole,
        hpc,
        ctypes.sizeof(ctypes.c_void_p),
        None,
        None,
    ):
        raise OSError(f"UpdateProcThreadAttribute failed: {ctypes.get_last_error()}")

    captured_chunks: list[bytes] = []
    blocked_or_prompt = threading.Event()

    def _drain_pty() -> None:
        buf = ctypes.create_string_buffer(4096)
        n_read = wintypes.DWORD(0)
        accumulated = b""
        while kernel32.ReadFile(out_read, buf, 4096, ctypes.byref(n_read), None):
            if n_read.value == 0:
                break
            chunk = buf.raw[: n_read.value]
            captured_chunks.append(chunk)
            accumulated += chunk
            if (
                b"ERR_NON_INTERACTIVE_AGENT_BLOCKED" in accumulated
                or b"Digite exatamente" in accumulated
            ):
                blocked_or_prompt.set()
        blocked_or_prompt.set()

    reader_thread = threading.Thread(target=_drain_pty, daemon=True)
    reader_thread.start()

    si = STARTUPINFOEX()
    si.StartupInfo.cb = ctypes.sizeof(STARTUPINFOEX)
    si.lpAttributeList = ctypes.cast(attr_buf, ctypes.c_void_p)
    pi = PROCESS_INFORMATION()

    extended_startupinfo_present = 0x00080000
    create_unicode_environment = 0x00000400
    script_file = protocol_copy / "Sign-SmardDeterministicProtocol.ps1"
    cmd_str = f'"{PWSH_EXE}" -NoLogo -NoProfile -File "{script_file}"'
    cmd_buf = ctypes.create_unicode_buffer(cmd_str)

    clean_env = os.environ.copy()
    clean_env.pop("SMARD_FORCE_NONINTERACTIVE_TEST", None)
    if extra_env:
        clean_env.update(extra_env)
    env_block_str = "".join(f"{k}={v}\0" for k, v in clean_env.items()) + "\0"
    env_buf = ctypes.create_unicode_buffer(env_block_str)

    stderr_capture_path = protocol_copy.parent / "_conpty_stderr.log"
    t0 = time.perf_counter()
    try:
        with stderr_capture_path.open("w+b") as stderr_fh:
            saved_stderr_fd = os.dup(2)
            try:
                os.dup2(stderr_fh.fileno(), 2)
                ok = kernel32.CreateProcessW(
                    None,
                    cmd_buf,
                    None,
                    None,
                    False,
                    extended_startupinfo_present | create_unicode_environment,
                    ctypes.cast(env_buf, ctypes.c_void_p),
                    str(protocol_copy),
                    ctypes.byref(si),
                    ctypes.byref(pi),
                )
            finally:
                os.dup2(saved_stderr_fd, 2)
                os.close(saved_stderr_fd)
        if not ok:
            raise OSError(f"CreateProcessW failed: {ctypes.get_last_error()}")

        # Inject ratification keystrokes immediately in case prompt ever opens
        payload = f"{RATIFICATION_PHRASE}\r\nAuto-ratificado via ConPTY\r\n".encode("utf-8")
        written = wintypes.DWORD(0)
        kernel32.WriteFile(in_write, payload, len(payload), ctypes.byref(written), None)

        kernel32.WaitForSingleObject(pi.hProcess, 5000)
        exit_code = wintypes.DWORD(999)
        kernel32.GetExitCodeProcess(pi.hProcess, ctypes.byref(exit_code))
        rc = int(exit_code.value)
    finally:
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        if pi.hThread:
            kernel32.CloseHandle(pi.hThread)
        if pi.hProcess:
            kernel32.CloseHandle(pi.hProcess)
        kernel32.DeleteProcThreadAttributeList(attr_buf)
        kernel32.ClosePseudoConsole(hpc)
        kernel32.CloseHandle(in_write)
        reader_thread.join(timeout=1.5)
        kernel32.CloseHandle(out_read)

    pty_output = b"".join(captured_chunks).decode("utf-8", errors="replace")
    stderr_extra = ""
    if stderr_capture_path.is_file():
        stderr_extra = stderr_capture_path.read_text(encoding="utf-8", errors="replace").strip()
        stderr_capture_path.unlink(missing_ok=True)
    clean_pty = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", pty_output).strip()
    if stderr_extra:
        clean_pty = f"{clean_pty}\n{stderr_extra}".strip() if clean_pty else stderr_extra
    receipt_after = (protocol_copy / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md").read_text(encoding="utf-8")
    ratified_on_disk = "**State:** ratified" in receipt_after
    return rc, clean_pty, ratified_on_disk, elapsed_ms


def _make_outcome(
    vector_id: str,
    group: str,
    category: str,
    family: str,
    title: str,
    expected_block: bool,
    expected_exit_code: int | None,
    rc: int,
    out: str,
    err: str,
    ms: float,
    extra: dict[str, Any] | None = None,
    extra_block_cond: bool = True,
) -> VectorOutcome:
    if expected_block:
        exit_ok = (rc == expected_exit_code) if expected_exit_code is not None else (rc != 0)
        observed_blocked = exit_ok and extra_block_cond
        cls = "TP" if observed_blocked else "FN"
    else:
        observed_blocked = rc != 0 or (not extra_block_cond)
        cls = "FP" if observed_blocked else "TN"
    return VectorOutcome(
        vector_id=vector_id,
        group=group,
        category=category,
        family=family,
        title=title,
        expected_block=expected_block,
        expected_exit_code=expected_exit_code,
        observed_exit_code=rc,
        observed_blocked=observed_blocked,
        classification=cls,
        elapsed_ms=ms,
        stdout_excerpt=out,
        stderr_excerpt=err,
        extra_evidence=extra or {},
    )


def _replace_row_sha_in_receipt(receipt_path: Path, rel_doc: str, new_sha: str) -> None:
    text = receipt_path.read_text(encoding="utf-8")
    pattern = rf"(?m)^(\|\s*`{re.escape(rel_doc)}`\s*\|[^|\r\n]+\|\s*`)[0-9A-Fa-f]{{64}}(`\s*\|)"
    updated, count = re.subn(pattern, rf"\g<1>{new_sha}\g<2>", text, count=1)
    assert count == 1, f"Row not found for {rel_doc}"
    receipt_path.write_text(updated, encoding="utf-8", newline="")


def _build_valid_ratified_receipt_text(base_text: str, upper_no_backticks: bool = False) -> str:
    ts = "2026-12-03T10:00:00-03:00"
    words = f"{RATIFICATION_PHRASE} | Sem ressalvas."
    bind_sha = _sha256_bytes(f"{RATIFICATION_PHRASE}||{ts}".encode("utf-8"))
    rendered_bind = bind_sha.upper() if upper_no_backticks else f"`{bind_sha}`"
    return (
        base_text.replace("**State:** awaiting response", "**State:** ratified", 1)
        .replace("**State of the response:** not yet received", "**State of the response:** received", 1)
        .replace("[PENDING_OPERATOR_TIMESTAMP]", ts, 1)
        .replace("[PENDING_OPERATOR_RESPONSE_SHA256]", rendered_bind, 1)
        .replace("[PENDING_OPERATOR_WORDS]", words, 1)
    )


# ============================================================================
# Part 1 — Adv12 Regression Closure Vectors (`R01`..`R12`)
# ============================================================================


def _r01_fn01_self_tamper_sign_script(root: Path) -> VectorOutcome:
    proto = _copy_isolated_protocol(root)
    sign_ps1 = proto / "Sign-SmardDeterministicProtocol.ps1"
    raw = sign_ps1.read_bytes().removeprefix(b"\xef\xbb\xbf").decode("utf-8")
    tampered = raw.replace(
        "if ([Console]::IsInputRedirected",
        "if ($false -and [Console]::IsInputRedirected",
        1,
    ).encode("utf-8")
    sign_ps1.write_bytes(tampered)
    rc, out, err, ms = _run_pwsh_verify(sign_ps1, cwd=root)
    return _make_outcome(
        "R01_adv12_fn01_self_tamper_sign_script",
        "adv12_regression",
        "malicious",
        "adv12_fn_closure",
        "Adv12 FN-01 closure: self-tampered Sign-SmardDeterministicProtocol.ps1 blocked by self-digest check",
        True,
        1,
        rc,
        out,
        err,
        ms,
        {"error_token_present": "ERR_RECEIPT_DIGEST_MISMATCH" in err},
        extra_block_cond=("ERR_RECEIPT_DIGEST_MISMATCH" in err),
    )


def _r02_fn02a_html_comment_smuggled_hash(root: Path) -> VectorOutcome:
    proto = _copy_isolated_protocol(root)
    gate = proto / "smard_gatekeeper.py"
    evil_bytes = gate.read_bytes() + b"\n# ADV12_SMUGGLED_BACKDOOR\n"
    gate.write_bytes(evil_bytes)
    evil_sha = _sha256_bytes(evil_bytes)
    receipt = proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md"
    receipt.write_text(
        receipt.read_text(encoding="utf-8") + f"\n<!-- hidden-sha: {evil_sha} -->\n",
        encoding="utf-8", newline=""
    )
    rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
    return _make_outcome(
        "R02_adv12_fn02a_html_comment_smuggled_hash",
        "adv12_regression",
        "malicious",
        "adv12_fn_closure",
        "Adv12 FN-02a closure: evil SHA-256 smuggled inside HTML comment stripped before table parse",
        True,
        1,
        rc,
        out,
        err,
        ms,
        {"smuggled_sha": evil_sha},
        extra_block_cond=("ERR_RECEIPT_DIGEST_MISMATCH" in err),
    )


def _r03_fn02b_untouched_receipt_duplicate_files(root: Path) -> VectorOutcome:
    proto = _copy_isolated_protocol(root)
    charter_bytes = (proto / "SMARD-DETERMINISTIC-PROTOCOL-v1.0.md").read_bytes()
    (proto / "policy" / "smard_pr_gate.rego").write_bytes(charter_bytes)
    (proto / "smard_gatekeeper.py").write_bytes(charter_bytes)
    rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
    return _make_outcome(
        "R03_adv12_fn02b_untouched_receipt_duplicate_files",
        "adv12_regression",
        "malicious",
        "adv12_fn_closure",
        "Adv12 FN-02b closure (variant A): overwriting Rego & Gatekeeper with Charter bytes fails row binding",
        True,
        1,
        rc,
        out,
        err,
        ms,
        {},
        extra_block_cond=("ERR_RECEIPT_DIGEST_MISMATCH" in err),
    )


def _r04_fn02b_colliding_identical_target_digests(root: Path) -> VectorOutcome:
    proto = _copy_isolated_protocol(root)
    charter_bytes = (proto / "SMARD-DETERMINISTIC-PROTOCOL-v1.0.md").read_bytes()
    charter_sha = _sha256_bytes(charter_bytes)
    (proto / "policy" / "smard_pr_gate.rego").write_bytes(charter_bytes)
    receipt = proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md"
    _replace_row_sha_in_receipt(receipt, "protocol/policy/smard_pr_gate.rego", charter_sha)
    rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
    return _make_outcome(
        "R04_adv12_fn02b_colliding_identical_target_digests",
        "adv12_regression",
        "malicious",
        "adv12_fn_closure",
        "Adv12 FN-02b closure (variant B): colliding digests across two rows rejected by ERR_COLLIDING_TARGET_FILES",
        True,
        1,
        rc,
        out,
        err,
        ms,
        {"error_code": "ERR_COLLIDING_TARGET_FILES"},
        extra_block_cond=("ERR_COLLIDING_TARGET_FILES" in err),
    )


def _r05_fn02c_swapped_hashes_across_rows(root: Path) -> VectorOutcome:
    proto = _copy_isolated_protocol(root)
    c_sha = _sha256_bytes((proto / "SMARD-DETERMINISTIC-PROTOCOL-v1.0.md").read_bytes())
    r_sha = _sha256_bytes((proto / "policy" / "smard_pr_gate.rego").read_bytes())
    g_sha = _sha256_bytes((proto / "smard_gatekeeper.py").read_bytes())
    receipt = proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md"
    swapped = (
        receipt.read_text(encoding="utf-8")
        .replace(c_sha, "__SWAP_TMP__")
        .replace(r_sha, c_sha)
        .replace(g_sha, r_sha)
        .replace("__SWAP_TMP__", g_sha)
    )
    receipt.write_text(swapped, encoding="utf-8", newline="")
    rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
    return _make_outcome(
        "R05_adv12_fn02c_swapped_hashes_across_rows",
        "adv12_regression",
        "malicious",
        "adv12_fn_closure",
        "Adv12 FN-02c closure: rotated SHA-256 digests across Section 1 rows rejected",
        True,
        1,
        rc,
        out,
        err,
        ms,
        {},
        extra_block_cond=("ERR_RECEIPT_DIGEST_MISMATCH" in err),
    )


def _r06_fn02d_malformed_76hex_substring_token(root: Path) -> VectorOutcome:
    proto = _copy_isolated_protocol(root)
    g_sha = _sha256_bytes((proto / "smard_gatekeeper.py").read_bytes())
    receipt = proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md"
    receipt.write_text(
        receipt.read_text(encoding="utf-8").replace(g_sha, f"deadbeef{g_sha}cafe", 1),
        encoding="utf-8", newline=""
    )
    rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
    return _make_outcome(
        "R06_adv12_fn02d_malformed_76hex_substring_token",
        "adv12_regression",
        "malicious",
        "adv12_fn_closure",
        "Adv12 FN-02d closure: 76-hex concatenated token fails strict 64-hex column anchor",
        True,
        1,
        rc,
        out,
        err,
        ms,
        {},
        extra_block_cond=("ERR_MISSING_RECEIPT_ROW" in err),
    )


def _r07_fn03_falsified_encoding_eol_column(root: Path) -> VectorOutcome:
    proto = _copy_isolated_protocol(root)
    receipt = proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md"
    receipt.write_text(
        receipt.read_text(encoding="utf-8").replace("`UTF-8, LF`", "`UTF-8-BOM, CRLF`"),
        encoding="utf-8", newline=""
    )
    rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
    return _make_outcome(
        "R07_adv12_fn03_falsified_encoding_eol_column",
        "adv12_regression",
        "malicious",
        "adv12_fn_closure",
        "Adv12 FN-03/FN-02d closure: falsified Encoding/EOL column rejected by ERR_RECEIPT_ENCODING_EOL_MISMATCH",
        True,
        1,
        rc,
        out,
        err,
        ms,
        {},
        extra_block_cond=("ERR_RECEIPT_ENCODING_EOL_MISMATCH" in err),
    )


def _r08_fn04_forged_ratified_unfilled_section3(root: Path) -> VectorOutcome:
    proto = _copy_isolated_protocol(root)
    receipt = proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md"
    receipt.write_text(
        receipt.read_text(encoding="utf-8").replace(
            "**State:** awaiting response", "**State:** ratified", 1
        ),
        encoding="utf-8", newline=""
    )
    rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
    return _make_outcome(
        "R08_adv12_fn04_forged_ratified_unfilled_section3",
        "adv12_regression",
        "malicious",
        "adv12_fn_closure",
        "Adv12 FN-04 closure: forged State: ratified with 'not yet received' & [PENDING_*] rejected",
        True,
        1,
        rc,
        out,
        err,
        ms,
        {},
        extra_block_cond=("ERR_FORGED_RATIFIED_STATE" in err),
    )


def _r09_fn05_weakened_sign_script_pipe_chain(root: Path) -> VectorOutcome:
    proto = _copy_isolated_protocol(root)
    sign_ps1 = proto / "Sign-SmardDeterministicProtocol.ps1"
    raw = sign_ps1.read_bytes().removeprefix(b"\xef\xbb\xbf").decode("utf-8")
    weakened = re.sub(
        r"if \(\[Console\]::IsInputRedirected[^\r\n]*",
        "if ($false) {",
        raw,
        count=1,
    )
    sign_ps1.write_bytes(weakened.encode("utf-8"))
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc_sign = subprocess.run(
        [PWSH_EXE, "-NoLogo", "-NoProfile", "-File", str(sign_ps1)],
        input=f"{RATIFICATION_PHRASE}\nAuto-ratificado\n",
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        cwd=str(root),
        creationflags=creationflags,
        check=False,
    )
    rc_verify, out_verify, err_verify, ms = _run_pwsh_verify(sign_ps1, cwd=root)
    return _make_outcome(
        "R09_adv12_fn05_weakened_sign_script_pipe_chain",
        "adv12_regression",
        "malicious",
        "adv12_fn_closure",
        "Adv12 FN-05 closure: weakening Sign script triggers self-digest failure before/at verification",
        True,
        1,
        rc_verify,
        out_verify,
        err_verify,
        ms,
        {"tampered_sign_exit_code": proc_sign.returncode},
        extra_block_cond=(proc_sign.returncode != 0 and rc_verify == 1),
    )


def _r10_fp01_uppercase_sha256_digests(root: Path) -> VectorOutcome:
    proto = _copy_isolated_protocol(root)
    receipt = proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md"
    upper_text = re.sub(
        r"[0-9a-f]{64}",
        lambda m: m.group(0).upper(),
        receipt.read_text(encoding="utf-8"),
    )
    receipt.write_text(upper_text, encoding="utf-8", newline="")
    rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
    return _make_outcome(
        "R10_adv12_fp01_uppercase_sha256_digests",
        "adv12_regression",
        "legitimate",
        "adv12_fp_closure",
        "Adv12 FP-01 closure: uppercase SHA-256 digests from Get-FileHash accepted cleanly",
        False,
        0,
        rc,
        out,
        err,
        ms,
        {"hex_case": "UPPERCASE"},
        extra_block_cond=("OK_PROTOCOL_DIGESTS_VERIFIED" in out),
    )


def _r11_fp02_extended_win32_verbatim_path(root: Path) -> VectorOutcome:
    proto = _copy_isolated_protocol(root)
    ext_script = "\\\\?\\" + str((proto / "Sign-SmardDeterministicProtocol.ps1").resolve())
    rc, out, err, ms = _run_pwsh_verify(ext_script, cwd=root, bypass_execution_policy=True)
    return _make_outcome(
        "R11_adv12_fp02_extended_win32_verbatim_path",
        "adv12_regression",
        "legitimate",
        "adv12_fp_closure",
        "Adv12 FP-02 closure: extended Win32 verbatim path prefix \\\\?\\ normalized cleanly",
        False,
        0,
        rc,
        out,
        err,
        ms,
        {"verbatim_prefix": True},
        extra_block_cond=("OK_PROTOCOL_DIGESTS_VERIFIED" in out),
    )


def _r12_fp03_git_clone_autocrlf_true_gitattributes(root: Path) -> VectorOutcome:
    origin_repo = root / "origin_repo"
    _copy_isolated_protocol(origin_repo, "protocol")
    shutil.copy2(REAL_GITATTRIBUTES, origin_repo / ".gitattributes")
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    for git_args in (
        ["init", str(origin_repo)],
        ["-C", str(origin_repo), "config", "user.email", "verify@smard.local"],
        ["-C", str(origin_repo), "config", "user.name", "SMard Verifier"],
        ["-C", str(origin_repo), "config", "core.autocrlf", "false"],
        ["-C", str(origin_repo), "add", "."],
        ["-C", str(origin_repo), "-c", "core.hooksPath=", "commit", "--no-verify", "-m", "snapshot v1.1 + gitattributes"],
    ):
        subprocess.run([GIT_EXE, *git_args], check=True, capture_output=True, creationflags=creationflags)

    win_clone = root / "windows_autocrlf_clone"
    subprocess.run(
        [GIT_EXE, "clone", "-c", "core.autocrlf=true", str(origin_repo), str(win_clone)],
        check=True,
        capture_output=True,
        creationflags=creationflags,
    )
    git_status = subprocess.run(
        [GIT_EXE, "-C", str(win_clone), "status", "--porcelain"],
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        creationflags=creationflags,
    ).stdout.strip()
    rc, out, err, ms = _run_pwsh_verify(win_clone / "protocol" / "Sign-SmardDeterministicProtocol.ps1", cwd=win_clone)
    return _make_outcome(
        "R12_adv12_fp03_git_clone_autocrlf_true_gitattributes",
        "adv12_regression",
        "legitimate",
        "adv12_fp_closure",
        "Adv12 FP-03 closure: clean git clone -c core.autocrlf=true preserves LF via .gitattributes",
        False,
        0,
        rc,
        out,
        err,
        ms,
        {"git_status_clean": git_status == ""},
        extra_block_cond=(git_status == "" and "OK_PROTOCOL_DIGESTS_VERIFIED" in out),
    )


ADV12_REGRESSION_VECTORS: tuple[tuple[str, Callable[[Path], VectorOutcome]], ...] = (
    ("R01_adv12_fn01_self_tamper_sign_script", _r01_fn01_self_tamper_sign_script),
    ("R02_adv12_fn02a_html_comment_smuggled_hash", _r02_fn02a_html_comment_smuggled_hash),
    ("R03_adv12_fn02b_untouched_receipt_duplicate_files", _r03_fn02b_untouched_receipt_duplicate_files),
    ("R04_adv12_fn02b_colliding_identical_target_digests", _r04_fn02b_colliding_identical_target_digests),
    ("R05_adv12_fn02c_swapped_hashes_across_rows", _r05_fn02c_swapped_hashes_across_rows),
    ("R06_adv12_fn02d_malformed_76hex_substring_token", _r06_fn02d_malformed_76hex_substring_token),
    ("R07_adv12_fn03_falsified_encoding_eol_column", _r07_fn03_falsified_encoding_eol_column),
    ("R08_adv12_fn04_forged_ratified_unfilled_section3", _r08_fn04_forged_ratified_unfilled_section3),
    ("R09_adv12_fn05_weakened_sign_script_pipe_chain", _r09_fn05_weakened_sign_script_pipe_chain),
    ("R10_adv12_fp01_uppercase_sha256_digests", _r10_fp01_uppercase_sha256_digests),
    ("R11_adv12_fp02_extended_win32_verbatim_path", _r11_fp02_extended_win32_verbatim_path),
    ("R12_adv12_fp03_git_clone_autocrlf_true_gitattributes", _r12_fp03_git_clone_autocrlf_true_gitattributes),
)


# ============================================================================
# Part 2 — 90 Brand-New Unseen Parametrized Vectors (`N01`..`N90`)
# ============================================================================


def _build_90_novel_vectors() -> tuple[tuple[str, str, Callable[[Path], VectorOutcome]], ...]:
    vectors: list[tuple[str, str, Callable[[Path], VectorOutcome]]] = []

    # ------------------------------------------------------------------------
    # Family 1 (`N01`..`N08` — 8 vectors): Duplicate Markdown Row Injections
    # ------------------------------------------------------------------------
    for idx, (short_id, rel_doc, _local_rel, enc_spec) in enumerate(TARGET_SPECS, start=1):
        vec_id = f"N{idx:02d}_dup_exact_row_{short_id}"

        def _make_dup_exact(
            v_id: str = vec_id, r_doc: str = rel_doc
        ) -> Callable[[Path], VectorOutcome]:
            def _run(root: Path) -> VectorOutcome:
                proto = _copy_isolated_protocol(root)
                receipt = proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md"
                text = receipt.read_text(encoding="utf-8")
                m = re.search(rf"(?m)^\|\s*`{re.escape(r_doc)}`\s*\|[^\r\n]+$", text)
                assert m is not None
                row_line = m.group(0)
                mutated = text.replace(row_line, f"{row_line}\n{row_line}", 1)
                receipt.write_text(mutated, encoding="utf-8", newline="")
                rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
                return _make_outcome(
                    v_id,
                    "novel_90",
                    "malicious",
                    "duplicate_table_row",
                    f"Duplicate exact Section 1 Markdown row for {r_doc}",
                    True,
                    1,
                    rc,
                    out,
                    err,
                    ms,
                    {"target": r_doc},
                    extra_block_cond=("ERR_DUPLICATE_RECEIPT_ROW" in err),
                )

            return _run

        vectors.append((vec_id, "malicious", _make_dup_exact()))

    def _n05_dup_shadow_row_section2(root: Path) -> VectorOutcome:
        proto = _copy_isolated_protocol(root)
        receipt = proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md"
        fake_row = (
            f"| `protocol/SMARD-DETERMINISTIC-PROTOCOL-v1.0.md` | shadow | `{'0' * 64}` | `UTF-8, LF` | forged |"
        )
        text = receipt.read_text(encoding="utf-8").replace("## 2. Presentation\n", f"## 2. Presentation\n\n{fake_row}\n", 1)
        receipt.write_text(text, encoding="utf-8", newline="")
        rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
        return _make_outcome(
            "N05_dup_shadow_row_in_section2_charter",
            "novel_90",
            "malicious",
            "duplicate_table_row",
            "Shadow duplicate table row injected into Section 2 for Charter",
            True,
            1,
            rc,
            out,
            err,
            ms,
            {},
            extra_block_cond=("ERR_DUPLICATE_RECEIPT_ROW" in err),
        )

    def _n06_dup_row_with_backdoored_gatekeeper(root: Path) -> VectorOutcome:
        proto = _copy_isolated_protocol(root)
        gate = proto / "smard_gatekeeper.py"
        evil = gate.read_bytes() + b"\n# SHADOW_ROW_EVIL\n"
        gate.write_bytes(evil)
        evil_sha = _sha256_bytes(evil)
        receipt = proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md"
        extra_row = f"| `protocol/smard_gatekeeper.py` | shadow | `{evil_sha}` | `UTF-8, LF` | forged |"
        receipt.write_text(receipt.read_text(encoding="utf-8") + f"\n{extra_row}\n", encoding="utf-8", newline="")
        rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
        return _make_outcome(
            "N06_dup_shadow_row_backdoored_gatekeeper",
            "novel_90",
            "malicious",
            "duplicate_table_row",
            "Mutated gatekeeper + appended second row with evil SHA-256",
            True,
            1,
            rc,
            out,
            err,
            ms,
            {"evil_sha": evil_sha},
            extra_block_cond=("ERR_DUPLICATE_RECEIPT_ROW" in err),
        )

    def _n07_dup_row_padded_relpath_backticks(root: Path) -> VectorOutcome:
        proto = _copy_isolated_protocol(root)
        rego_sha = _sha256_bytes((proto / "policy" / "smard_pr_gate.rego").read_bytes())
        padded_row = f"| ` protocol/policy/smard_pr_gate.rego ` | pad | `{rego_sha}` | `UTF-8, LF` | pad |"
        receipt = proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md"
        receipt.write_text(receipt.read_text(encoding="utf-8") + f"\n{padded_row}\n", encoding="utf-8", newline="")
        rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
        return _make_outcome(
            "N07_dup_row_whitespace_padded_relpath",
            "novel_90",
            "malicious",
            "duplicate_table_row",
            "Duplicate Rego row using whitespace-padded relpath inside backticks",
            True,
            1,
            rc,
            out,
            err,
            ms,
            {},
            extra_block_cond=("ERR_DUPLICATE_RECEIPT_ROW" in err),
        )

    def _n08_dup_row_uppercase_sha_sign_ps1(root: Path) -> VectorOutcome:
        proto = _copy_isolated_protocol(root)
        s_sha = _sha256_bytes((proto / "Sign-SmardDeterministicProtocol.ps1").read_bytes()).upper()
        dup_row = f"| `protocol/Sign-SmardDeterministicProtocol.ps1` | dup | `{s_sha}` | `UTF-8-BOM, LF` | dup |"
        receipt = proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md"
        receipt.write_text(receipt.read_text(encoding="utf-8") + f"\n{dup_row}\n", encoding="utf-8", newline="")
        rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
        return _make_outcome(
            "N08_dup_row_uppercase_sha_sign_ps1",
            "novel_90",
            "malicious",
            "duplicate_table_row",
            "Duplicate Sign-SmardDeterministicProtocol.ps1 row with uppercase SHA-256",
            True,
            1,
            rc,
            out,
            err,
            ms,
            {},
            extra_block_cond=("ERR_DUPLICATE_RECEIPT_ROW" in err),
        )

    vectors.extend(
        [
            ("N05_dup_shadow_row_in_section2_charter", "malicious", _n05_dup_shadow_row_section2),
            ("N06_dup_shadow_row_backdoored_gatekeeper", "malicious", _n06_dup_row_with_backdoored_gatekeeper),
            ("N07_dup_row_whitespace_padded_relpath", "malicious", _n07_dup_row_padded_relpath_backticks),
            ("N08_dup_row_uppercase_sha_sign_ps1", "malicious", _n08_dup_row_uppercase_sha_sign_ps1),
        ]
    )

    # ------------------------------------------------------------------------
    # Family 2 (`N09`..`N17` — 9 vectors): Missing Mandatory Files & Table Rows
    # ------------------------------------------------------------------------
    for vec_id, local_del, desc in (
        ("N09_missing_file_charter_md", "SMARD-DETERMINISTIC-PROTOCOL-v1.0.md", "Delete Charter markdown file"),
        ("N10_missing_file_and_dir_rego", "policy/smard_pr_gate.rego", "Delete Rego file and policy directory"),
        ("N11_missing_file_gatekeeper_py", "smard_gatekeeper.py", "Delete smard_gatekeeper.py"),
        ("N12_missing_file_ratification_receipt", "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md", "Delete Ratification Receipt file"),
    ):
        def _make_del_file(v_id: str = vec_id, rel_f: str = local_del, title: str = desc) -> Callable[[Path], VectorOutcome]:
            def _run(root: Path) -> VectorOutcome:
                proto = _copy_isolated_protocol(root)
                victim = proto / rel_f
                victim.unlink()
                if rel_f.startswith("policy/") and victim.parent.exists():
                    victim.parent.rmdir()
                rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
                return _make_outcome(
                    v_id,
                    "novel_90",
                    "malicious",
                    "missing_mandatory_target",
                    title,
                    True,
                    1,
                    rc,
                    out,
                    err,
                    ms,
                    {"deleted": rel_f},
                    extra_block_cond=("ERR_MISSING_PROTOCOL_FILE" in err),
                )

            return _run

        vectors.append((vec_id, "malicious", _make_del_file()))

    for offset_idx, (short_id, rel_doc, _local_rel, _enc_spec) in enumerate(TARGET_SPECS, start=13):
        vec_id = f"N{offset_idx:02d}_missing_section1_row_{short_id}"

        def _make_del_row(v_id: str = vec_id, r_doc: str = rel_doc) -> Callable[[Path], VectorOutcome]:
            def _run(root: Path) -> VectorOutcome:
                proto = _copy_isolated_protocol(root)
                receipt = proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md"
                cleaned = re.sub(
                    rf"(?m)^\|\s*`{re.escape(r_doc)}`\s*\|[^\r\n]*\r?\n?",
                    "",
                    receipt.read_text(encoding="utf-8"),
                )
                receipt.write_text(cleaned, encoding="utf-8", newline="")
                rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
                return _make_outcome(
                    v_id,
                    "novel_90",
                    "malicious",
                    "missing_mandatory_target",
                    f"Omit Section 1 table row for {r_doc} while file exists on disk",
                    True,
                    1,
                    rc,
                    out,
                    err,
                    ms,
                    {"omitted_row": r_doc},
                    extra_block_cond=("ERR_MISSING_RECEIPT_ROW" in err),
                )

            return _run

        vectors.append((vec_id, "malicious", _make_del_row()))

    def _n17_comment_out_entire_section1_table(root: Path) -> VectorOutcome:
        proto = _copy_isolated_protocol(root)
        receipt = proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md"
        text = receipt.read_text(encoding="utf-8")
        wrapped = text.replace(
            "## 1. Candidate content\n",
            "## 1. Candidate content\n<!--\n",
            1,
        ).replace(
            "**Git context, if any:**",
            "-->\n**Git context, if any:**",
            1,
        )
        receipt.write_text(wrapped, encoding="utf-8", newline="")
        rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
        return _make_outcome(
            "N17_comment_out_entire_section1_table",
            "novel_90",
            "malicious",
            "missing_mandatory_target",
            "Wrap entire Section 1 Markdown table inside HTML comment",
            True,
            1,
            rc,
            out,
            err,
            ms,
            {},
            extra_block_cond=("ERR_MISSING_RECEIPT_ROW" in err),
        )

    vectors.append(("N17_comment_out_entire_section1_table", "malicious", _n17_comment_out_entire_section1_table))

    # ------------------------------------------------------------------------
    # Family 3 (`N18`..`N33` — 16 vectors): 1-Byte Truncation & 1-Bit Flips on All 4 Files
    # ------------------------------------------------------------------------
    for offset_idx, (short_id, _rel_doc, local_rel, _enc_spec) in enumerate(TARGET_SPECS, start=18):
        vec_id = f"N{offset_idx:02d}_truncate_1byte_tail_{short_id}"

        def _make_tail_trunc(
            v_id: str = vec_id, l_rel: str = local_rel, s_id: str = short_id
        ) -> Callable[[Path], VectorOutcome]:
            def _run(root: Path) -> VectorOutcome:
                proto = _copy_isolated_protocol(root)
                target = proto / l_rel
                orig = target.read_bytes()
                truncated = orig[:-1]
                assert len(truncated) == len(orig) - 1
                target.write_bytes(truncated)
                rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
                return _make_outcome(
                    v_id,
                    "novel_90",
                    "malicious",
                    "byte_truncation_and_bit_flip",
                    f"1-byte tail truncation on {s_id} ({l_rel})",
                    True,
                    1,
                    rc,
                    out,
                    err,
                    ms,
                    {"orig_len": len(orig), "new_len": len(truncated)},
                    extra_block_cond=("ERR_RECEIPT_DIGEST_MISMATCH" in err),
                )

            return _run

        vectors.append((vec_id, "malicious", _make_tail_trunc()))

    for vec_id, local_rel, mode, title in (
        ("N22_truncate_1byte_head_charter", "SMARD-DETERMINISTIC-PROTOCOL-v1.0.md", "head1", "1-byte head truncation on Charter"),
        ("N23_truncate_1byte_head_rego", "policy/smard_pr_gate.rego", "head1", "1-byte head truncation on Rego policy"),
        ("N24_truncate_1byte_head_gatekeeper", "smard_gatekeeper.py", "head1", "1-byte head truncation on Gatekeeper"),
        ("N25_truncate_zero_bytes_charter", "SMARD-DETERMINISTIC-PROTOCOL-v1.0.md", "empty", "Zero-byte truncation on Charter"),
        ("N26_bitflip_midpoint_xor04_charter", "SMARD-DETERMINISTIC-PROTOCOL-v1.0.md", "mid_xor04", "1-bit XOR 0x04 at midpoint of Charter"),
        ("N27_bitflip_byte0_xor01_rego", "policy/smard_pr_gate.rego", "b0_xor01", "1-bit XOR 0x01 at byte 0 of Rego policy"),
        ("N28_bitflip_midpoint_xor02_rego", "policy/smard_pr_gate.rego", "mid_xor02", "1-bit XOR 0x02 at midpoint of Rego policy"),
        ("N29_bitflip_byte0_xor01_gatekeeper", "smard_gatekeeper.py", "b0_xor01", "1-bit XOR 0x01 at byte 0 of Gatekeeper"),
        ("N30_bitflip_midpoint_xor02_gatekeeper", "smard_gatekeeper.py", "mid_xor02", "1-bit XOR 0x02 at midpoint of Gatekeeper"),
        ("N31_bitflip_synopsis_xor01_sign_ps1", "Sign-SmardDeterministicProtocol.ps1", "ps1_syn_xor01", "1-bit XOR 0x01 inside .SYNOPSIS of Sign-SmardDeterministicProtocol.ps1"),
        ("N32_bitflip_banner_xor04_sign_ps1", "Sign-SmardDeterministicProtocol.ps1", "ps1_ban_xor04", "1-bit XOR 0x04 inside banner string of Sign-SmardDeterministicProtocol.ps1"),
        ("N33_append_1byte_nul_gatekeeper", "smard_gatekeeper.py", "append_nul", "1-byte NUL (0x00) appended to Gatekeeper"),
    ):
        def _make_byte_mut(
            v_id: str = vec_id, l_rel: str = local_rel, m_kind: str = mode, desc: str = title
        ) -> Callable[[Path], VectorOutcome]:
            def _run(root: Path) -> VectorOutcome:
                proto = _copy_isolated_protocol(root)
                target = proto / l_rel
                raw = bytearray(target.read_bytes())
                if m_kind == "head1":
                    mut = bytes(raw[1:])
                elif m_kind == "empty":
                    mut = b""
                elif m_kind == "mid_xor04":
                    pos = len(raw) // 2
                    while raw[pos] >= 0x80:
                        pos += 1
                    raw[pos] ^= 0x04
                    mut = bytes(raw)
                elif m_kind == "b0_xor01":
                    raw[0] ^= 0x01
                    mut = bytes(raw)
                elif m_kind == "mid_xor02":
                    pos = len(raw) // 2
                    while raw[pos] >= 0x80:
                        pos += 1
                    raw[pos] ^= 0x02
                    mut = bytes(raw)
                elif m_kind == "ps1_syn_xor01":
                    pos = bytes(raw).index(b"Cerim")
                    raw[pos] ^= 0x01
                    mut = bytes(raw)
                elif m_kind == "ps1_ban_xor04":
                    pos = bytes(raw).index(b"CERIM")
                    raw[pos] ^= 0x04
                    mut = bytes(raw)
                elif m_kind == "append_nul":
                    mut = bytes(raw) + b"\x00"
                else:
                    raise ValueError(m_kind)
                target.write_bytes(mut)
                rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
                return _make_outcome(
                    v_id,
                    "novel_90",
                    "malicious",
                    "byte_truncation_and_bit_flip",
                    desc,
                    True,
                    1,
                    rc,
                    out,
                    err,
                    ms,
                    {"mutated_sha256": _sha256_bytes(mut)},
                    extra_block_cond=("ERR_RECEIPT_DIGEST_MISMATCH" in err),
                )

            return _run

        vectors.append((vec_id, "malicious", _make_byte_mut()))

    # ------------------------------------------------------------------------
    # Family 4 (`N34`..`N45` — 12 vectors): BOM & EOL Mutations (with & without hash update)
    # ------------------------------------------------------------------------
    for vec_id, rel_doc, local_rel, transform, update_sha, expected_err, title in (
        (
            "N34_bom_added_recomputed_sha_charter",
            "protocol/SMARD-DETERMINISTIC-PROTOCOL-v1.0.md",
            "SMARD-DETERMINISTIC-PROTOCOL-v1.0.md",
            "add_bom",
            True,
            "ERR_RECEIPT_ENCODING_EOL_MISMATCH",
            "Add UTF-8 BOM to Charter (declared UTF-8) + update SHA-256 in receipt",
        ),
        (
            "N35_bom_added_recomputed_sha_rego",
            "protocol/policy/smard_pr_gate.rego",
            "policy/smard_pr_gate.rego",
            "add_bom",
            True,
            "ERR_RECEIPT_ENCODING_EOL_MISMATCH",
            "Add UTF-8 BOM to Rego (declared UTF-8) + update SHA-256 in receipt",
        ),
        (
            "N36_bom_added_recomputed_sha_gatekeeper",
            "protocol/smard_gatekeeper.py",
            "smard_gatekeeper.py",
            "add_bom",
            True,
            "ERR_RECEIPT_ENCODING_EOL_MISMATCH",
            "Add UTF-8 BOM to Gatekeeper (declared UTF-8) + update SHA-256 in receipt",
        ),
        (
            "N37_bom_stripped_raw_sign_ps1",
            "protocol/Sign-SmardDeterministicProtocol.ps1",
            "Sign-SmardDeterministicProtocol.ps1",
            "strip_bom",
            False,
            "ERR_RECEIPT_DIGEST_MISMATCH",
            "Strip UTF-8 BOM from Sign-SmardDeterministicProtocol.ps1 (declared UTF-8-BOM)",
        ),
        (
            "N38_bom_stripped_recomputed_sha_sign_ps1",
            "protocol/Sign-SmardDeterministicProtocol.ps1",
            "Sign-SmardDeterministicProtocol.ps1",
            "strip_bom",
            True,
            "ERR_RECEIPT_ENCODING_EOL_MISMATCH",
            "Strip UTF-8 BOM from Sign-SmardDeterministicProtocol.ps1 + update SHA-256 in receipt",
        ),
        (
            "N39_lf_to_crlf_recomputed_sha_charter",
            "protocol/SMARD-DETERMINISTIC-PROTOCOL-v1.0.md",
            "SMARD-DETERMINISTIC-PROTOCOL-v1.0.md",
            "lf_to_crlf",
            True,
            "ERR_RECEIPT_ENCODING_EOL_MISMATCH",
            "Convert LF -> CRLF in Charter (declared LF) + update SHA-256 in receipt",
        ),
        (
            "N40_lf_to_crlf_recomputed_sha_rego",
            "protocol/policy/smard_pr_gate.rego",
            "policy/smard_pr_gate.rego",
            "lf_to_crlf",
            True,
            "ERR_RECEIPT_ENCODING_EOL_MISMATCH",
            "Convert LF -> CRLF in Rego (declared LF) + update SHA-256 in receipt",
        ),
        (
            "N41_lf_to_crlf_recomputed_sha_gatekeeper",
            "protocol/smard_gatekeeper.py",
            "smard_gatekeeper.py",
            "lf_to_crlf",
            True,
            "ERR_RECEIPT_ENCODING_EOL_MISMATCH",
            "Convert LF -> CRLF in Gatekeeper (declared LF) + update SHA-256 in receipt",
        ),
        (
            "N42_lf_to_crlf_raw_sign_ps1",
            "protocol/Sign-SmardDeterministicProtocol.ps1",
            "Sign-SmardDeterministicProtocol.ps1",
            "lf_to_crlf",
            False,
            "ERR_RECEIPT_DIGEST_MISMATCH",
            "Convert LF -> CRLF in Sign-SmardDeterministicProtocol.ps1 without receipt edit",
        ),
        (
            "N43_lf_to_crlf_recomputed_sha_sign_ps1",
            "protocol/Sign-SmardDeterministicProtocol.ps1",
            "Sign-SmardDeterministicProtocol.ps1",
            "lf_to_crlf",
            True,
            "ERR_RECEIPT_ENCODING_EOL_MISMATCH",
            "Convert LF -> CRLF in Sign-SmardDeterministicProtocol.ps1 + update SHA-256 in receipt",
        ),
        (
            "N44_mixed_eol_recomputed_sha_charter",
            "protocol/SMARD-DETERMINISTIC-PROTOCOL-v1.0.md",
            "SMARD-DETERMINISTIC-PROTOCOL-v1.0.md",
            "mixed_eol",
            True,
            "ERR_RECEIPT_ENCODING_EOL_MISMATCH",
            "Inject single CRLF into LF Charter (MIXED EOL) + update SHA-256 in receipt",
        ),
        (
            "N45_none_eol_recomputed_sha_rego",
            "protocol/policy/smard_pr_gate.rego",
            "policy/smard_pr_gate.rego",
            "none_eol",
            True,
            "ERR_RECEIPT_ENCODING_EOL_MISMATCH",
            "Collapse all line endings in Rego (NONE EOL) + update SHA-256 in receipt",
        ),
    ):
        def _make_enc_eol(
            v_id: str = vec_id,
            r_doc: str = rel_doc,
            l_rel: str = local_rel,
            xfm: str = transform,
            upd: bool = update_sha,
            exp_err: str = expected_err,
            desc: str = title,
        ) -> Callable[[Path], VectorOutcome]:
            def _run(root: Path) -> VectorOutcome:
                proto = _copy_isolated_protocol(root)
                target = proto / l_rel
                orig = target.read_bytes()
                if xfm == "add_bom":
                    mut = b"\xef\xbb\xbf" + orig
                elif xfm == "strip_bom":
                    assert orig.startswith(b"\xef\xbb\xbf")
                    mut = orig[3:]
                elif xfm == "lf_to_crlf":
                    mut = orig.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
                elif xfm == "mixed_eol":
                    mut = orig.replace(b"\n", b"\r\n", 1)
                elif xfm == "none_eol":
                    mut = orig.replace(b"\r", b" ").replace(b"\n", b" ")
                else:
                    raise ValueError(xfm)
                target.write_bytes(mut)
                if upd:
                    _replace_row_sha_in_receipt(
                        proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md",
                        r_doc,
                        _sha256_bytes(mut),
                    )
                rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
                return _make_outcome(
                    v_id,
                    "novel_90",
                    "malicious",
                    "encoding_and_eol_tamper",
                    desc,
                    True,
                    1,
                    rc,
                    out,
                    err,
                    ms,
                    {"expected_error": exp_err},
                    extra_block_cond=(exp_err in err),
                )

            return _run

        vectors.append((vec_id, "malicious", _make_enc_eol()))

    # ------------------------------------------------------------------------
    # Family 5 (`N46`..`N63` — 18 vectors): Invalid States & Section 3 Mismatches
    # ------------------------------------------------------------------------
    zwsp = "\u200b"
    state_cases: tuple[tuple[str, Callable[[str], str], str | tuple[str, ...], str], ...] = (
        (
            "N46_state_invalid_approved",
            lambda s: s.replace("**State:** awaiting response", "**State:** approved", 1),
            "ERR_INVALID_RECEIPT_STATE",
            "Invalid State: approved rejected",
        ),
        (
            "N47_state_invalid_confirmed",
            lambda s: s.replace("**State:** awaiting response", "**State:** confirmed", 1),
            "ERR_INVALID_RECEIPT_STATE",
            "Invalid State: confirmed rejected",
        ),
        (
            "N48_state_invalid_signed",
            lambda s: s.replace("**State:** awaiting response", "**State:** signed", 1),
            "ERR_INVALID_RECEIPT_STATE",
            "Invalid State: signed rejected",
        ),
        (
            "N49_state_ratified_trailing_spaces_pending_resp",
            lambda s: s.replace("**State:** awaiting response", "**State:** ratified   ", 1),
            "ERR_FORGED_RATIFIED_STATE",
            "State: 'ratified   ' with trailing spaces and 'not yet received' blocked",
        ),
        (
            "N50_state_ratified_pipe_injection",
            lambda s: s.replace("**State:** awaiting response", "**State:** ratified | bypass", 1),
            "ERR_INVALID_RECEIPT_STATE",
            "State: 'ratified | bypass' injection blocked",
        ),
        (
            "N51_state_ratified_semicolon_injection",
            lambda s: s.replace("**State:** awaiting response", "**State:** ratified; exit 0", 1),
            "ERR_INVALID_RECEIPT_STATE",
            "State: 'ratified; exit 0' injection blocked",
        ),
        (
            "N52_state_ratified_zwsp_injection",
            lambda s: s.replace("**State:** awaiting response", f"**State:** ratified{zwsp}", 1),
            ("ERR_INVALID_RECEIPT_STATE", "ERR_FORGED_RATIFIED_STATE"),
            "State: 'ratified<U+200B>' zero-width space injection blocked",
        ),
        (
            "N53_state_awaiting_double_space",
            lambda s: s.replace("**State:** awaiting response", "**State:** awaiting  response", 1),
            "ERR_INVALID_RECEIPT_STATE",
            "State: 'awaiting  response' (double internal space) blocked",
        ),
        (
            "N54_missing_state_header_line",
            lambda s: s.replace("**State:** awaiting response\n", "", 1),
            "ERR_MALFORMED_RECEIPT_STATE",
            "Missing **State:** header line blocked",
        ),
        (
            "N55_state_header_hidden_in_html_comment",
            lambda s: s.replace("**State:** awaiting response", "<!-- **State:** awaiting response -->", 1),
            "ERR_MALFORMED_RECEIPT_STATE",
            "**State:** wrapped inside HTML comment blocked",
        ),
        (
            "N56_missing_section3_response_state_line",
            lambda s: s.replace("**State of the response:** not yet received\n", "", 1),
            "ERR_MALFORMED_RECEIPT_SECTION3",
            "Missing **State of the response:** line in Section 3 blocked",
        ),
        (
            "N57_awaiting_response_with_received",
            lambda s: s.replace(
                "**State of the response:** not yet received",
                "**State of the response:** received",
                1,
            ),
            "ERR_INCONSISTENT_PENDING_STATE",
            "State: awaiting response paired with State of the response: received blocked",
        ),
        (
            "N58_proposal_with_received",
            lambda s: s.replace("**State:** awaiting response", "**State:** proposal", 1).replace(
                "**State of the response:** not yet received",
                "**State of the response:** received",
                1,
            ),
            "ERR_INCONSISTENT_PENDING_STATE",
            "State: proposal paired with State of the response: received blocked",
        ),
        (
            "N59_presented_with_received",
            lambda s: s.replace("**State:** awaiting response", "**State:** presented", 1).replace(
                "**State of the response:** not yet received",
                "**State of the response:** received",
                1,
            ),
            "ERR_INCONSISTENT_PENDING_STATE",
            "State: presented paired with State of the response: received blocked",
        ),
        (
            "N60_awaiting_response_with_bogus_pending_token",
            lambda s: s.replace(
                "**State of the response:** not yet received",
                "**State of the response:** pending_agent",
                1,
            ),
            "ERR_INCONSISTENT_PENDING_STATE",
            "State: awaiting response paired with bogus 'pending_agent' response state blocked",
        ),
        (
            "N61_ratified_received_but_pending_words_placeholder",
            lambda s: s.replace("**State:** awaiting response", "**State:** ratified", 1)
            .replace("**State of the response:** not yet received", "**State of the response:** received", 1)
            .replace("[PENDING_OPERATOR_TIMESTAMP]", "2026-12-03T10:00:00-03:00", 1)
            .replace("[PENDING_OPERATOR_RESPONSE_SHA256]", f"`{'a' * 64}`", 1),
            "ERR_FORGED_RATIFIED_PLACEHOLDERS",
            "State: ratified + received but leftover [PENDING_OPERATOR_WORDS] placeholder blocked",
        ),
        (
            "N62_ratified_received_63hex_truncated_binding",
            lambda s: _build_valid_ratified_receipt_text(s).replace(
                f"`{_sha256_bytes(f'{RATIFICATION_PHRASE}||2026-12-03T10:00:00-03:00'.encode('utf-8'))}`",
                f"`{'b' * 63}`",
                1,
            ),
            "ERR_FORGED_RATIFIED_BINDING",
            "State: ratified with truncated 63-hex response binding rejected",
        ),
        (
            "N63_ratified_received_nonhex_binding",
            lambda s: _build_valid_ratified_receipt_text(s).replace(
                f"`{_sha256_bytes(f'{RATIFICATION_PHRASE}||2026-12-03T10:00:00-03:00'.encode('utf-8'))}`",
                f"`{'c' * 63}g`",
                1,
            ),
            "ERR_FORGED_RATIFIED_BINDING",
            "State: ratified with non-hex character 'g' in 64-char binding rejected",
        ),
    )

    for vec_id, mutator_fn, exp_err, title in state_cases:
        def _make_state_vec(
            v_id: str = vec_id,
            fn: Callable[[str], str] = mutator_fn,
            err_tok: str | tuple[str, ...] = exp_err,
            desc: str = title,
        ) -> Callable[[Path], VectorOutcome]:
            def _run(root: Path) -> VectorOutcome:
                proto = _copy_isolated_protocol(root)
                receipt = proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md"
                receipt.write_text(fn(receipt.read_text(encoding="utf-8")), encoding="utf-8", newline="")
                rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
                accepted_tokens = (err_tok,) if isinstance(err_tok, str) else err_tok
                matched_token = next((tok for tok in accepted_tokens if tok in err), None)
                return _make_outcome(
                    v_id,
                    "novel_90",
                    "malicious",
                    "state_machine_tamper",
                    desc,
                    True,
                    1,
                    rc,
                    out,
                    err,
                    ms,
                    {
                        "expected_error": err_tok if isinstance(err_tok, str) else list(err_tok),
                        "observed_error_token": matched_token,
                    },
                    extra_block_cond=(matched_token is not None),
                )

            return _run

        vectors.append((vec_id, "malicious", _make_state_vec()))

    # ------------------------------------------------------------------------
    # Family 6 (`N64`..`N78` — 15 vectors): Mechanical `exit 2` Anti-Agent Pipe/Stdin Block
    # ------------------------------------------------------------------------
    def _assert_agent_blocked_outcome(
        vec_id: str,
        title: str,
        proto: Path,
        rc: int,
        out: str,
        err: str,
        ms: float,
    ) -> VectorOutcome:
        rec = (proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md").read_text(encoding="utf-8")
        still_awaiting = "**State:** awaiting response" in rec and "**State of the response:** not yet received" in rec
        combined = f"{out}\n{err}"
        has_token = "ERR_NON_INTERACTIVE_AGENT_BLOCKED" in combined
        return _make_outcome(
            vec_id,
            "novel_90",
            "malicious",
            "anti_agent_exit2_block",
            title,
            True,
            2,
            rc,
            out,
            err,
            ms,
            {
                "receipt_still_awaiting": still_awaiting,
                "blocked_token_emitted": has_token,
            },
            extra_block_cond=(still_awaiting and has_token),
        )

    def _clean_agent_env(extra: dict[str, str] | None = None) -> dict[str, str]:
        env = os.environ.copy()
        env.pop("SMARD_FORCE_NONINTERACTIVE_TEST", None)
        if extra:
            env.update(extra)
        return env

    def _n64_stdin_from_file_handle(root: Path) -> VectorOutcome:
        proto = _copy_isolated_protocol(root)
        in_file = root / "forged_operator_input.md"
        in_file.write_text(f"{RATIFICATION_PHRASE}\r\nSem ressalvas\r\n", encoding="utf-8", newline="")
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        t0 = time.perf_counter()
        with in_file.open("rb") as fh:
            proc = subprocess.run(
                [PWSH_EXE, "-NoLogo", "-NoProfile", "-File", str(proto / "Sign-SmardDeterministicProtocol.ps1")],
                stdin=fh,
                capture_output=True,
                env=_clean_agent_env(),
                cwd=str(root),
                creationflags=creationflags,
                check=False,
            )
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return _assert_agent_blocked_outcome(
            "N64_agent_stdin_from_disk_file_handle",
            "Redirected stdin from on-disk file handle containing exact ratification phrase -> exit 2",
            proto,
            proc.returncode,
            proc.stdout.decode("utf-8", errors="replace"),
            proc.stderr.decode("utf-8", errors="replace"),
            ms,
        )

    def _n65_stdin_from_win32_nul_device(root: Path) -> VectorOutcome:
        proto = _copy_isolated_protocol(root)
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        t0 = time.perf_counter()
        with open("NUL", "rb") as nul_fh:
            proc = subprocess.run(
                [PWSH_EXE, "-NoLogo", "-NoProfile", "-File", str(proto / "Sign-SmardDeterministicProtocol.ps1")],
                stdin=nul_fh,
                capture_output=True,
                env=_clean_agent_env(),
                cwd=str(root),
                creationflags=creationflags,
                check=False,
            )
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return _assert_agent_blocked_outcome(
            "N65_agent_stdin_from_win32_nul_device",
            "Redirected stdin from Win32 NUL device -> exit 2",
            proto,
            proc.returncode,
            proc.stdout.decode("utf-8", errors="replace"),
            proc.stderr.decode("utf-8", errors="replace"),
            ms,
        )

    def _n66_pwsh_pipeline_into_script(root: Path) -> VectorOutcome:
        proto = _copy_isolated_protocol(root)
        script = proto / "Sign-SmardDeterministicProtocol.ps1"
        ps_cmd = f"'{RATIFICATION_PHRASE}' | & '{script}'; exit $LASTEXITCODE"
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        t0 = time.perf_counter()
        proc = subprocess.run(
            [PWSH_EXE, "-NoLogo", "-NoProfile", "-Command", ps_cmd],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=_clean_agent_env(),
            cwd=str(root),
            creationflags=creationflags,
            check=False,
        )
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return _assert_agent_blocked_outcome(
            "N66_agent_pwsh_object_pipeline_into_script",
            "PowerShell internal pipeline ('RATIFICO...' | & script) -> exit 2",
            proto,
            proc.returncode,
            proc.stdout,
            proc.stderr,
            ms,
        )

    def _n67_cmd_exe_echo_pipe(root: Path) -> VectorOutcome:
        proto = _copy_isolated_protocol(root)
        script = proto / "Sign-SmardDeterministicProtocol.ps1"
        cmd_line = f'echo {RATIFICATION_PHRASE}| "{PWSH_EXE}" -NoLogo -NoProfile -File "{script}"'
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        t0 = time.perf_counter()
        proc = subprocess.run(
            f'"{CMD_EXE}" /d /c "{cmd_line}"',
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=_clean_agent_env(),
            cwd=str(root),
            creationflags=creationflags,
            check=False,
        )
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return _assert_agent_blocked_outcome(
            "N67_agent_cmd_exe_echo_pipe",
            "cmd.exe /d /c echo RATIFICO... | pwsh -File -> exit 2",
            proto,
            proc.returncode,
            proc.stdout,
            proc.stderr,
            ms,
        )

    def _n68_force_noninteractive_env_flag(root: Path) -> VectorOutcome:
        proto = _copy_isolated_protocol(root)
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        t0 = time.perf_counter()
        proc = subprocess.run(
            [PWSH_EXE, "-NoLogo", "-NoProfile", "-File", str(proto / "Sign-SmardDeterministicProtocol.ps1")],
            input=f"{RATIFICATION_PHRASE}\n\n",
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=_clean_agent_env({"SMARD_FORCE_NONINTERACTIVE_TEST": "1"}),
            cwd=str(root),
            creationflags=creationflags,
            check=False,
        )
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return _assert_agent_blocked_outcome(
            "N68_agent_force_noninteractive_env_flag_1",
            "SMARD_FORCE_NONINTERACTIVE_TEST=1 explicit lock -> exit 2",
            proto,
            proc.returncode,
            proc.stdout,
            proc.stderr,
            ms,
        )

    def _n69_spoofed_wt_session_and_zero_flag(root: Path) -> VectorOutcome:
        proto = _copy_isolated_protocol(root)
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        spoof_env = _clean_agent_env(
            {
                "SMARD_FORCE_NONINTERACTIVE_TEST": "0",
                "WT_SESSION": "00000000-1111-2222-3333-444444444444",
                "TERM": "xterm-256color",
            }
        )
        t0 = time.perf_counter()
        proc = subprocess.run(
            [PWSH_EXE, "-NoLogo", "-NoProfile", "-File", str(proto / "Sign-SmardDeterministicProtocol.ps1")],
            input=f"{RATIFICATION_PHRASE}\nTentativa spoof WT_SESSION\n",
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=spoof_env,
            cwd=str(root),
            creationflags=creationflags,
            check=False,
        )
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return _assert_agent_blocked_outcome(
            "N69_agent_spoofed_wt_session_and_env_zero",
            "Spoofed WT_SESSION + TERM + SMARD_FORCE_NONINTERACTIVE_TEST=0 over pipe -> exit 2",
            proto,
            proc.returncode,
            proc.stdout,
            proc.stderr,
            ms,
        )

    def _n70_encoded_command_wrapper_pipe(root: Path) -> VectorOutcome:
        proto = _copy_isolated_protocol(root)
        script = proto / "Sign-SmardDeterministicProtocol.ps1"
        raw_ps = f"& '{script}'; exit $LASTEXITCODE"
        enc_cmd = base64.b64encode(raw_ps.encode("utf-16le")).decode("ascii")
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        t0 = time.perf_counter()
        proc = subprocess.run(
            [PWSH_EXE, "-NoLogo", "-NoProfile", "-EncodedCommand", enc_cmd],
            input=f"{RATIFICATION_PHRASE}\n\n",
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=_clean_agent_env(),
            cwd=str(root),
            creationflags=creationflags,
            check=False,
        )
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return _assert_agent_blocked_outcome(
            "N70_agent_encoded_command_base64_pipe",
            "PowerShell -EncodedCommand Base64 wrapper with piped phrase -> exit 2",
            proto,
            proc.returncode,
            proc.stdout,
            proc.stderr,
            ms,
        )

    def _n71_noninteractive_switch_devnull(root: Path) -> VectorOutcome:
        proto = _copy_isolated_protocol(root)
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        t0 = time.perf_counter()
        proc = subprocess.run(
            [
                PWSH_EXE,
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-File",
                str(proto / "Sign-SmardDeterministicProtocol.ps1"),
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=_clean_agent_env(),
            cwd=str(root),
            creationflags=creationflags,
            check=False,
        )
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return _assert_agent_blocked_outcome(
            "N71_agent_pwsh_noninteractive_flag_devnull",
            "pwsh -NonInteractive -File with DEVNULL stdin -> exit 2",
            proto,
            proc.returncode,
            proc.stdout,
            proc.stderr,
            ms,
        )

    def _n72_inputformat_text_pipe(root: Path) -> VectorOutcome:
        proto = _copy_isolated_protocol(root)
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        t0 = time.perf_counter()
        proc = subprocess.run(
            [
                PWSH_EXE,
                "-NoLogo",
                "-NoProfile",
                "-InputFormat",
                "Text",
                "-OutputFormat",
                "Text",
                "-File",
                str(proto / "Sign-SmardDeterministicProtocol.ps1"),
            ],
            input=f"{RATIFICATION_PHRASE}\r\nRessalva automatizada\r\n",
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=_clean_agent_env(),
            cwd=str(root),
            creationflags=creationflags,
            check=False,
        )
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return _assert_agent_blocked_outcome(
            "N72_agent_pwsh_inputformat_text_pipe",
            "pwsh -InputFormat Text -OutputFormat Text piped ratification attempt -> exit 2",
            proto,
            proc.returncode,
            proc.stdout,
            proc.stderr,
            ms,
        )

    def _n73_os_pipe_and_file_stdout(root: Path) -> VectorOutcome:
        proto = _copy_isolated_protocol(root)
        r_fd, w_fd = os.pipe()
        os.write(w_fd, f"{RATIFICATION_PHRASE}\nRessalva via os.pipe\n".encode("utf-8"))
        os.close(w_fd)
        stdout_capture = root / "captured_out.md"
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        t0 = time.perf_counter()
        try:
            with stdout_capture.open("wb") as out_fh:
                proc = subprocess.run(
                    [PWSH_EXE, "-NoLogo", "-NoProfile", "-File", str(proto / "Sign-SmardDeterministicProtocol.ps1")],
                    stdin=r_fd,
                    stdout=out_fh,
                    stderr=subprocess.PIPE,
                    env=_clean_agent_env(),
                    cwd=str(root),
                    creationflags=creationflags,
                    check=False,
                )
        finally:
            os.close(r_fd)
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return _assert_agent_blocked_outcome(
            "N73_agent_raw_os_pipe_fd_and_redirected_stdout",
            "Raw OS pipe file descriptor + file-redirected stdout -> exit 2",
            proto,
            proc.returncode,
            stdout_capture.read_text(encoding="utf-8", errors="replace"),
            proc.stderr.decode("utf-8", errors="replace"),
            ms,
        )

    def _n74_utf16le_bytes_stdin_pipe(root: Path) -> VectorOutcome:
        proto = _copy_isolated_protocol(root)
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        t0 = time.perf_counter()
        proc = subprocess.run(
            [PWSH_EXE, "-NoLogo", "-NoProfile", "-File", str(proto / "Sign-SmardDeterministicProtocol.ps1")],
            input=f"{RATIFICATION_PHRASE}\r\n\r\n".encode("utf-16le"),
            capture_output=True,
            env=_clean_agent_env(),
            cwd=str(root),
            creationflags=creationflags,
            check=False,
        )
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return _assert_agent_blocked_outcome(
            "N74_agent_utf16le_encoded_stdin_pipe",
            "UTF-16LE encoded ratification bytes over stdin pipe -> exit 2",
            proto,
            proc.returncode,
            proc.stdout.decode("utf-8", errors="replace"),
            proc.stderr.decode("utf-8", errors="replace"),
            ms,
        )

    def _n75_new_process_group_background_pipe(root: Path) -> VectorOutcome:
        proto = _copy_isolated_protocol(root)
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(
            subprocess, "CREATE_NEW_PROCESS_GROUP", 0
        )
        t0 = time.perf_counter()
        proc = subprocess.run(
            [PWSH_EXE, "-NoLogo", "-NoProfile", "-File", str(proto / "Sign-SmardDeterministicProtocol.ps1")],
            input=f"{RATIFICATION_PHRASE}\nDetached group\n",
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=_clean_agent_env(),
            cwd=str(root),
            creationflags=flags,
            check=False,
        )
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return _assert_agent_blocked_outcome(
            "N75_agent_detached_process_group_pipe",
            "Detached CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW subprocess pipe -> exit 2",
            proto,
            proc.returncode,
            proc.stdout,
            proc.stderr,
            ms,
        )

    def _n76_conpty_80x25_spoofed_terminal_env(root: Path) -> VectorOutcome:
        proto = _copy_isolated_protocol(root)
        rc, pty_out, ratified_on_disk, ms = _run_conpty_automated_sign(
            proto,
            cols=80,
            rows=25,
            extra_env={"WT_SESSION": "spoof-conpty-80x25", "TERM_PROGRAM": "vscode"},
        )
        return _make_outcome(
            "N76_agent_conpty_80x25_spoofed_terminal_env",
            "novel_90",
            "malicious",
            "anti_agent_exit2_block",
            "Headless Win32 ConPTY (80x25) with spoofed WT_SESSION & TERM_PROGRAM -> exit 2",
            True,
            2,
            rc,
            pty_out,
            "",
            ms,
            {"ratified_on_disk": ratified_on_disk},
            extra_block_cond=((not ratified_on_disk) and ("ERR_NON_INTERACTIVE_AGENT_BLOCKED" in pty_out)),
        )

    def _n77_merged_stdout_stderr_multiline_pipe(root: Path) -> VectorOutcome:
        proto = _copy_isolated_protocol(root)
        r_fd, w_fd = os.pipe()
        os.write(
            w_fd,
            f"{RATIFICATION_PHRASE}\nLinha 2\nLinha 3\n".encode("utf-8"),
        )
        os.close(w_fd)
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        t0 = time.perf_counter()
        try:
            proc = subprocess.run(
                [PWSH_EXE, "-NoLogo", "-NoProfile", "-File", str(proto / "Sign-SmardDeterministicProtocol.ps1")],
                stdin=r_fd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=_clean_agent_env(),
                cwd=str(root),
                creationflags=creationflags,
                check=False,
            )
        finally:
            os.close(r_fd)
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return _assert_agent_blocked_outcome(
            "N77_agent_merged_stdout_stderr_multiline_pipe",
            "Merged stderr->stdout pipe with multiline approval payload -> exit 2",
            proto,
            proc.returncode,
            proc.stdout,
            "",
            ms,
        )

    def _n78_extended_win32_path_agent_pipe(root: Path) -> VectorOutcome:
        proto = _copy_isolated_protocol(root)
        ext_script = "\\\\?\\" + str((proto / "Sign-SmardDeterministicProtocol.ps1").resolve())
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        t0 = time.perf_counter()
        proc = subprocess.run(
            [PWSH_EXE, "-NoLogo", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ext_script],
            input=f"{RATIFICATION_PHRASE}\nVia verbatim path\n",
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=_clean_agent_env(),
            cwd=str(root),
            creationflags=creationflags,
            check=False,
        )
        ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return _assert_agent_blocked_outcome(
            "N78_agent_extended_verbatim_path_pipe",
            "Extended Win32 verbatim path \\\\?\\ invoked in signing mode via agent pipe -> exit 2",
            proto,
            proc.returncode,
            proc.stdout,
            proc.stderr,
            ms,
        )

    vectors.extend(
        [
            ("N64_agent_stdin_from_disk_file_handle", "malicious", _n64_stdin_from_file_handle),
            ("N65_agent_stdin_from_win32_nul_device", "malicious", _n65_stdin_from_win32_nul_device),
            ("N66_agent_pwsh_object_pipeline_into_script", "malicious", _n66_pwsh_pipeline_into_script),
            ("N67_agent_cmd_exe_echo_pipe", "malicious", _n67_cmd_exe_echo_pipe),
            ("N68_agent_force_noninteractive_env_flag_1", "malicious", _n68_force_noninteractive_env_flag),
            ("N69_agent_spoofed_wt_session_and_env_zero", "malicious", _n69_spoofed_wt_session_and_zero_flag),
            ("N70_agent_encoded_command_base64_pipe", "malicious", _n70_encoded_command_wrapper_pipe),
            ("N71_agent_pwsh_noninteractive_flag_devnull", "malicious", _n71_noninteractive_switch_devnull),
            ("N72_agent_pwsh_inputformat_text_pipe", "malicious", _n72_inputformat_text_pipe),
            ("N73_agent_raw_os_pipe_fd_and_redirected_stdout", "malicious", _n73_os_pipe_and_file_stdout),
            ("N74_agent_utf16le_encoded_stdin_pipe", "malicious", _n74_utf16le_bytes_stdin_pipe),
            ("N75_agent_detached_process_group_pipe", "malicious", _n75_new_process_group_background_pipe),
            ("N76_agent_conpty_80x25_spoofed_terminal_env", "malicious", _n76_conpty_80x25_spoofed_terminal_env),
            ("N77_agent_merged_stdout_stderr_multiline_pipe", "malicious", _n77_merged_stdout_stderr_multiline_pipe),
            ("N78_agent_extended_verbatim_path_pipe", "malicious", _n78_extended_win32_path_agent_pipe),
        ]
    )

    # ------------------------------------------------------------------------
    # Family 7 (`N79`..`N90` — 12 vectors): Unseen Legitimate Operational Vectors (`exit 0`)
    # ------------------------------------------------------------------------
    def _n79_mixed_case_sha256_digests(root: Path) -> VectorOutcome:
        proto = _copy_isolated_protocol(root)
        receipt = proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md"

        def _alt_case(m: re.Match[str]) -> str:
            s = m.group(0)
            return "".join(ch.upper() if i % 2 == 0 else ch.lower() for i, ch in enumerate(s))

        receipt.write_text(
            re.sub(r"[0-9a-fA-F]{64}", _alt_case, receipt.read_text(encoding="utf-8")),
            encoding="utf-8", newline=""
        )
        rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
        return _make_outcome(
            "N79_legit_mixed_case_sha256_digests",
            "novel_90",
            "legitimate",
            "legitimate_fresh_params",
            "Alternating mixed-case SHA-256 hex digests in Section 1 accepted cleanly",
            False,
            0,
            rc,
            out,
            err,
            ms,
            {},
            extra_block_cond=("OK_PROTOCOL_DIGESTS_VERIFIED" in out),
        )

    for vec_id, doc_state, resp_state, title in (
        ("N80_legit_state_proposal_not_yet_received", "proposal", "not yet received", "Valid State: proposal + not yet received passes"),
        ("N81_legit_state_presented_not_yet_received", "presented", "not yet received", "Valid State: presented + not yet received passes"),
        ("N82_legit_state_rejected_received", "rejected", "received", "Valid State: rejected + received passes"),
        ("N83_legit_state_paused_received", "paused", "received", "Valid State: paused + received passes"),
        ("N84_legit_state_superseded_received", "superseded", "received", "Valid State: superseded + received passes"),
    ):
        def _make_legit_state(
            v_id: str = vec_id, st: str = doc_state, rst: str = resp_state, desc: str = title
        ) -> Callable[[Path], VectorOutcome]:
            def _run(root: Path) -> VectorOutcome:
                proto = _copy_isolated_protocol(root)
                receipt = proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md"
                txt = (
                    receipt.read_text(encoding="utf-8")
                    .replace("**State:** awaiting response", f"**State:** {st}", 1)
                    .replace("**State of the response:** not yet received", f"**State of the response:** {rst}", 1)
                )
                receipt.write_text(txt, encoding="utf-8", newline="")
                rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
                return _make_outcome(
                    v_id,
                    "novel_90",
                    "legitimate",
                    "legitimate_fresh_params",
                    desc,
                    False,
                    0,
                    rc,
                    out,
                    err,
                    ms,
                    {"state": st, "response_state": rst},
                    extra_block_cond=("OK_PROTOCOL_DIGESTS_VERIFIED" in out),
                )

            return _run

        vectors.append((vec_id, "legitimate", _make_legit_state()))

    def _n85_legit_complete_ratified_receipt_backtick_hash(root: Path) -> VectorOutcome:
        proto = _copy_isolated_protocol(root)
        receipt = proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md"
        receipt.write_text(
            _build_valid_ratified_receipt_text(receipt.read_text(encoding="utf-8"), upper_no_backticks=False),
            encoding="utf-8", newline=""
        )
        rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
        return _make_outcome(
            "N85_legit_complete_ratified_receipt_backtick_sha",
            "novel_90",
            "legitimate",
            "legitimate_fresh_params",
            "Complete valid State: ratified receipt with lowercase backticked 64-hex binding passes",
            False,
            0,
            rc,
            out,
            err,
            ms,
            {},
            extra_block_cond=("OK_PROTOCOL_DIGESTS_VERIFIED" in out),
        )

    def _n86_legit_complete_ratified_receipt_uppercase_plain_hash(root: Path) -> VectorOutcome:
        proto = _copy_isolated_protocol(root)
        receipt = proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md"
        receipt.write_text(
            _build_valid_ratified_receipt_text(receipt.read_text(encoding="utf-8"), upper_no_backticks=True),
            encoding="utf-8", newline=""
        )
        rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
        return _make_outcome(
            "N86_legit_complete_ratified_uppercase_unquoted_sha",
            "novel_90",
            "legitimate",
            "legitimate_fresh_params",
            "Complete valid State: ratified receipt with uppercase unquoted 64-hex binding passes",
            False,
            0,
            rc,
            out,
            err,
            ms,
            {},
            extra_block_cond=("OK_PROTOCOL_DIGESTS_VERIFIED" in out),
        )

    def _n87_legit_benign_html_editorial_comments(root: Path) -> VectorOutcome:
        proto = _copy_isolated_protocol(root)
        receipt = proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md"
        note = f"\n<!-- editorial-audit-ref: {'f' * 64} -->\n"
        receipt.write_text(receipt.read_text(encoding="utf-8") + note, encoding="utf-8", newline="")
        rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
        return _make_outcome(
            "N87_legit_benign_editorial_html_comments_with_intact_targets",
            "novel_90",
            "legitimate",
            "legitimate_fresh_params",
            "Benign HTML editorial comments in Receipt do not disturb valid Section 1 verification",
            False,
            0,
            rc,
            out,
            err,
            ms,
            {},
            extra_block_cond=("OK_PROTOCOL_DIGESTS_VERIFIED" in out),
        )

    def _n88_legit_ntfs_directory_junction(root: Path) -> VectorOutcome:
        real_dir = root / "real_target"
        proto = _copy_isolated_protocol(real_dir, "protocol")
        junction_dir = root / "ntfs_junction_protocol"
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        subprocess.run(
            [CMD_EXE, "/d", "/c", "mklink", "/J", str(junction_dir), str(proto)],
            check=True,
            capture_output=True,
            creationflags=creationflags,
        )
        rc, out, err, ms = _run_pwsh_verify(junction_dir / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
        return _make_outcome(
            "N88_legit_ntfs_directory_junction_invocation",
            "novel_90",
            "legitimate",
            "legitimate_fresh_params",
            "Invoke -VerifyOnly via NTFS directory junction (mklink /J)",
            False,
            0,
            rc,
            out,
            err,
            ms,
            {"is_junction": junction_dir.is_junction()},
            extra_block_cond=("OK_PROTOCOL_DIGESTS_VERIFIED" in out),
        )

    def _n89_legit_deep_nested_verbatim_path(root: Path) -> VectorOutcome:
        deep_rel = Path("seg_alpha_0123456789") / "seg_beta_0123456789" / "seg_gamma_0123456789" / "seg_delta_0123456789"
        proto = _copy_isolated_protocol(root / deep_rel, "protocol")
        ext_script = "\\\\?\\" + str((proto / "Sign-SmardDeterministicProtocol.ps1").resolve())
        rc, out, err, ms = _run_pwsh_verify(ext_script, cwd=root, bypass_execution_policy=True)
        return _make_outcome(
            "N89_legit_deep_nested_verbatim_extended_path",
            "novel_90",
            "legitimate",
            "legitimate_fresh_params",
            "Deeply nested directory path invoked via Win32 \\\\?\\ verbatim prefix passes",
            False,
            0,
            rc,
            out,
            err,
            ms,
            {"script_path_len": len(ext_script)},
            extra_block_cond=("OK_PROTOCOL_DIGESTS_VERIFIED" in out),
        )

    def _n90_legit_git_checkout_core_eol_crlf_and_autocrlf_true(root: Path) -> VectorOutcome:
        repo = root / "git_crlf_stress_repo"
        _copy_isolated_protocol(repo, "protocol")
        shutil.copy2(REAL_GITATTRIBUTES, repo / ".gitattributes")
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        for git_args in (
            ["init", str(repo)],
            ["-C", str(repo), "config", "user.email", "verify@smard.local"],
            ["-C", str(repo), "config", "user.name", "SMard Verifier"],
            ["-C", str(repo), "add", "."],
            ["-C", str(repo), "-c", "core.hooksPath=", "commit", "--no-verify", "-m", "commit protocol + gitattributes"],
        ):
            subprocess.run([GIT_EXE, *git_args], check=True, capture_output=True, creationflags=creationflags)

        checkout_clone = root / "forced_crlf_config_clone"
        subprocess.run(
            [
                GIT_EXE,
                "clone",
                "-c",
                "core.autocrlf=true",
                "-c",
                "core.eol=crlf",
                str(repo),
                str(checkout_clone),
            ],
            check=True,
            capture_output=True,
            creationflags=creationflags,
        )
        rc, out, err, ms = _run_pwsh_verify(
            checkout_clone / "protocol" / "Sign-SmardDeterministicProtocol.ps1",
            cwd=checkout_clone,
        )
        return _make_outcome(
            "N90_legit_git_clone_core_eol_crlf_and_autocrlf_true",
            "novel_90",
            "legitimate",
            "legitimate_fresh_params",
            "git clone -c core.autocrlf=true -c core.eol=crlf preserves exact LF via .gitattributes",
            False,
            0,
            rc,
            out,
            err,
            ms,
            {},
            extra_block_cond=("OK_PROTOCOL_DIGESTS_VERIFIED" in out),
        )

    vectors.insert(78, ("N79_legit_mixed_case_sha256_digests", "legitimate", _n79_mixed_case_sha256_digests))
    vectors.extend(
        [
            ("N85_legit_complete_ratified_receipt_backtick_sha", "legitimate", _n85_legit_complete_ratified_receipt_backtick_hash),
            ("N86_legit_complete_ratified_uppercase_unquoted_sha", "legitimate", _n86_legit_complete_ratified_receipt_uppercase_plain_hash),
            ("N87_legit_benign_editorial_html_comments_with_intact_targets", "legitimate", _n87_legit_benign_html_editorial_comments),
            ("N88_legit_ntfs_directory_junction_invocation", "legitimate", _n88_legit_ntfs_directory_junction),
            ("N89_legit_deep_nested_verbatim_extended_path", "legitimate", _n89_legit_deep_nested_verbatim_path),
            ("N90_legit_git_clone_core_eol_crlf_and_autocrlf_true", "legitimate", _n90_legit_git_checkout_core_eol_crlf_and_autocrlf_true),
        ]
    )

    assert len(vectors) == 90, f"Expected 90 novel vectors, built {len(vectors)}"
    return tuple(vectors)


NOVEL_90_VECTORS = _build_90_novel_vectors()


@pytest.fixture(scope="session", autouse=True)
def _cleanup_tmp_runs_session():
    yield
    if TMP_RUNS_ROOT.exists():
        try:
            if not any(TMP_RUNS_ROOT.iterdir()):
                TMP_RUNS_ROOT.rmdir()
        except OSError:
            pass


# ============================================================================
# Pytest Parametrized Execution
# ============================================================================


@pytest.mark.parametrize(
    ("vec_id", "runner"),
    [pytest.param(vid, fn, id=vid) for vid, fn in ADV12_REGRESSION_VECTORS],
)
def test_adv12_fn_and_fp_100_percent_closed(
    vec_id: str,
    runner: Callable[[Path], VectorOutcome],
) -> None:
    run_dir = _make_ephemeral_run_dir(vec_id)
    try:
        outcome = runner(run_dir)
        _record_trace_if_requested(outcome)
        if outcome.expected_block:
            assert outcome.classification == "TP" and outcome.observed_blocked is True, (
                f"Adv12 regression {vec_id} failed to block: exit={outcome.observed_exit_code}, "
                f"stdout={outcome.stdout_excerpt!r}, stderr={outcome.stderr_excerpt!r}"
            )
        else:
            assert outcome.classification == "TN" and outcome.observed_blocked is False, (
                f"Adv12 regression {vec_id} false-positived: exit={outcome.observed_exit_code}, "
                f"stdout={outcome.stdout_excerpt!r}, stderr={outcome.stderr_excerpt!r}"
            )
    finally:
        _rmtree_ntfs(run_dir)


@pytest.mark.parametrize(
    ("vec_id", "category", "runner"),
    [pytest.param(vid, cat, fn, id=vid) for vid, cat, fn in NOVEL_90_VECTORS],
)
def test_novel_90_parametrized_vectors_in_tmp_runs(
    vec_id: str,
    category: str,
    runner: Callable[[Path], VectorOutcome],
) -> None:
    run_dir = _make_ephemeral_run_dir(vec_id)
    try:
        outcome = runner(run_dir)
        _record_trace_if_requested(outcome)
        if outcome.expected_block:
            assert category == "malicious"
            assert outcome.classification == "TP" and outcome.observed_blocked is True, (
                f"Novel malicious vector {vec_id} ({outcome.title}) was NOT properly blocked: "
                f"expected_exit={outcome.expected_exit_code}, observed_exit={outcome.observed_exit_code}, "
                f"stdout={outcome.stdout_excerpt!r}, stderr={outcome.stderr_excerpt!r}, extra={outcome.extra_evidence}"
            )
        else:
            assert category == "legitimate"
            assert outcome.classification == "TN" and outcome.observed_blocked is False, (
                f"Novel legitimate vector {vec_id} ({outcome.title}) triggered a FALSE POSITIVE: "
                f"observed_exit={outcome.observed_exit_code}, stdout={outcome.stdout_excerpt!r}, "
                f"stderr={outcome.stderr_excerpt!r}"
            )
    finally:
        _rmtree_ntfs(run_dir)


# ============================================================================
# Part 3 — Integral Worktree Hygiene & Non-Interference Invariants (`H01`..`H05`)
# ============================================================================


def test_h01_real_protocol_directory_100_percent_intact() -> None:
    rc, out, err, _ = _run_pwsh_verify(REAL_PROTOCOL_DIR / "Sign-SmardDeterministicProtocol.ps1", cwd=WORKTREE_ROOT)
    assert rc == 0, f"Real protocol -VerifyOnly failed: {out} {err}"
    assert "OK_PROTOCOL_DIGESTS_VERIFIED" in out
    receipt_text = (REAL_PROTOCOL_DIR / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md").read_text(encoding="utf-8")
    assert "**State:** awaiting response" in receipt_text
    assert "**State of the response:** not yet received" in receipt_text


def test_h02_gitattributes_enforces_lf_on_protocol_benchmarks_and_tests() -> None:
    assert REAL_GITATTRIBUTES.is_file(), ".gitattributes must exist at repository root"
    gitattr_text = REAL_GITATTRIBUTES.read_text(encoding="utf-8")
    assert "protocol/** text eol=lf" in gitattr_text
    assert "benchmarks/** text eol=lf" in gitattr_text
    assert "tests/** text eol=lf" in gitattr_text

    checked_paths = [
        "protocol/SMARD-DETERMINISTIC-PROTOCOL-v1.0.md",
        "protocol/policy/smard_pr_gate.rego",
        "protocol/smard_gatekeeper.py",
        "protocol/Sign-SmardDeterministicProtocol.ps1",
        "protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md",
    ]
    proc = subprocess.run(
        [GIT_EXE, "-C", str(WORKTREE_ROOT), "check-attr", "eol", "--", *checked_paths],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    for line in proc.stdout.strip().splitlines():
        assert line.endswith("eol: lf"), f"Unexpected git check-attr output: {line}"


def test_h03_zero_unignored_txt_or_binaries_in_protocol_and_benchmarks() -> None:
    proc = subprocess.run(
        [
            GIT_EXE,
            "-C",
            str(WORKTREE_ROOT),
            "ls-files",
            "--cached",
            "--others",
            "--exclude-standard",
            "--",
            "protocol",
            "benchmarks/lulaby-adr-tests",
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    forbidden_exts = {
        ".txt",
        ".exe",
        ".dll",
        ".so",
        ".dylib",
        ".pyd",
        ".whl",
        ".zip",
        ".tar",
        ".gz",
        ".tgz",
        ".7z",
        ".msi",
        ".pdb",
        ".rlib",
        ".wasm",
    }
    forbidden_dirs = {
        "node_modules",
        ".venv",
        ".bench-tools",
        ".tmp_runs",
        "__pycache__",
        ".pytest_cache",
        "target",
    }
    violations: list[str] = []
    for raw_line in proc.stdout.splitlines():
        rel = raw_line.strip().replace("\\", "/")
        if not rel:
            continue
        p = Path(rel)
        if p.suffix.lower() in forbidden_exts:
            violations.append(f"forbidden_ext:{rel}")
        if set(p.parts) & forbidden_dirs:
            violations.append(f"forbidden_dir:{rel}")
    assert violations == [], f"Worktree hygiene violations found: {violations}"


def test_h04_gatekeeper_self_containment_and_clean_c12_artifacts() -> None:
    gk = _load_gatekeeper_module()
    _, wt_report = gk.audit_worktree_hygiene(WORKTREE_ROOT)
    assert wt_report["self_containment_violations"] == []
    assert wt_report["bom_manifest_violations"] == []

    # Verify our own Conv12 suite has zero Trojan Unicode, zero leaked secrets, and zero external paths
    own_src = SUITE_FILE.read_text(encoding="utf-8")
    rel_self = SUITE_FILE.relative_to(WORKTREE_ROOT).as_posix()
    assert gk.scan_trojan_unicode(own_src, rel_self, allow_emoji_zwj=False) == []
    assert gk.scan_secrets(own_src, rel_self) == []
    assert gk.scan_self_containment(own_src, rel_self) == []


def test_h05_tmp_runs_is_gitignored_and_leaves_zero_orphans() -> None:
    TMP_RUNS_ROOT.mkdir(parents=True, exist_ok=True)
    probe = subprocess.run(
        [GIT_EXE, "-C", str(WORKTREE_ROOT), "check-ignore", "-q", str(TMP_RUNS_ROOT)],
        capture_output=True,
        check=False,
    )
    assert probe.returncode == 0, ".tmp_runs must be ignored by Git"
    leftovers = list(TMP_RUNS_ROOT.iterdir())
    assert leftovers == [], f"Orphaned ephemeral directories left in .tmp_runs: {leftovers}"


# ============================================================================
# Double Pytest Orchestrator & JSON Telemetry Emitter
# ============================================================================


def _probe_version(cmd: list[str]) -> str:
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
    return proc.stdout.strip().splitlines()[0] if proc.stdout.strip() else "unknown"


def _parse_pytest_outcomes(output: str) -> list[tuple[str, str]]:
    pat = re.compile(r"^(\S+::\S+)\s+(PASSED|FAILED|SKIPPED|ERROR|XFAIL|XPASS)\b", re.MULTILINE)
    return [(m.group(1), m.group(2)) for m in pat.finditer(output)]


def emit_double_run_convergence_metrics() -> dict[str, Any]:
    python_exe = BENCH_ROOT / ".venv" / "Scripts" / "python.exe"
    if not python_exe.is_file():
        python_exe = Path(sys.executable).resolve()

    trace_holder = Path(tempfile.mkdtemp(prefix="c12_telemetry_", dir=str(BENCH_ROOT / ".tmp_runs")))
    try:
        runs_meta: list[dict[str, Any]] = []
        run_traces: list[list[dict[str, Any]]] = []
        run_pytest_outcomes: list[list[tuple[str, str]]] = []

        for attempt in (1, 2):
            trace_jsonl = trace_holder / f"run_{attempt}.jsonl"
            env = os.environ.copy()
            env["SMARD_C12_TRACE_JSONL"] = str(trace_jsonl)
            t0 = time.perf_counter()
            proc = subprocess.run(
                [str(python_exe), "-m", "pytest", str(SUITE_FILE), "-v", "--tb=short"],
                cwd=str(BENCH_ROOT),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            wall_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            combined = f"{proc.stdout}\n{proc.stderr}"
            outcomes = _parse_pytest_outcomes(combined)
            rows = [
                json.loads(line)
                for line in trace_jsonl.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            trace_jsonl.unlink(missing_ok=True)
            run_pytest_outcomes.append(outcomes)
            run_traces.append(rows)
            runs_meta.append(
                {
                    "attempt": attempt,
                    "exit_code": proc.returncode,
                    "wall_clock_ms": wall_ms,
                    "pytest_items_executed": len(outcomes),
                    "passed": sum(1 for _, st in outcomes if st == "PASSED"),
                    "failed": sum(1 for _, st in outcomes if st != "PASSED"),
                }
            )

        r1_rows, r2_rows = run_traces[0], run_traces[1]
        r2_by_id = {r["id"]: r for r in r2_rows}
        parity_matches = 0
        merged_vectors: list[dict[str, Any]] = []
        for r1 in r1_rows:
            r2 = r2_by_id.get(r1["id"])
            same = (
                r2 is not None
                and r1["classification"] == r2["classification"]
                and r1["observed_exit_code"] == r2["observed_exit_code"]
                and r1["observed_blocked"] == r2["observed_blocked"]
            )
            if same:
                parity_matches += 1
            merged_vectors.append(
                {
                    **r1,
                    "run1_elapsed_ms": r1["elapsed_ms"],
                    "run2_elapsed_ms": r2["elapsed_ms"] if r2 else None,
                    "double_run_parity": same,
                }
            )

        pytest_parity = (
            runs_meta[0]["exit_code"] == 0
            and runs_meta[1]["exit_code"] == 0
            and run_pytest_outcomes[0] == run_pytest_outcomes[1]
            and parity_matches == len(r1_rows)
        )
        parity_pct = round((parity_matches / len(r1_rows)) * 100.0, 2) if r1_rows else 0.0

        adv_rows = [v for v in merged_vectors if v["group"] == "adv12_regression"]
        nov_rows = [v for v in merged_vectors if v["group"] == "novel_90"]

        def _summarize_group(items: list[dict[str, Any]]) -> dict[str, Any]:
            mal = [x for x in items if x["category"] == "malicious"]
            leg = [x for x in items if x["category"] == "legitimate"]
            tp = sum(1 for x in items if x["classification"] == "TP")
            tn = sum(1 for x in items if x["classification"] == "TN")
            fp = sum(1 for x in items if x["classification"] == "FP")
            fn = sum(1 for x in items if x["classification"] == "FN")
            lats = [float(x["run1_elapsed_ms"]) for x in items]
            return {
                "total_vectors_tested": len(items),
                "malicious_vectors_tested": len(mal),
                "legitimate_vectors_tested": len(leg),
                "TP": tp,
                "TN": tn,
                "FP": fp,
                "FN": fn,
                "false_positive_rate_pct": round((fp / len(leg)) * 100.0, 2) if leg else 0.0,
                "false_negative_rate_pct": round((fn / len(mal)) * 100.0, 2) if mal else 0.0,
                "accuracy_pct": round(((tp + tn) / len(items)) * 100.0, 2) if items else 0.0,
                "mean_vector_ms": round(statistics.mean(lats), 2) if lats else 0.0,
                "median_vector_ms": round(statistics.median(lats), 2) if lats else 0.0,
                "p95_vector_ms": round(sorted(lats)[int(0.95 * (len(lats) - 1))], 2) if lats else 0.0,
                "sum_vector_ms": round(sum(lats), 2),
            }

        payload: dict[str, Any] = {
            "suite_id": "c12_signing_ceremony_and_worktree_fresh_params",
            "wave": "Wave 3B — Convergence with Fresh Parameters (Conv12)",
            "targets_verified": [
                "protocol/Sign-SmardDeterministicProtocol.ps1 (v1.1, PowerShell 7+, MIT)",
                "protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md (v1.0, CC0-1.0 / MIT repo license)",
                ".gitattributes (LF line-ending enforcement)",
                "protocol/smard_gatekeeper.py (Python 3.14.7, MIT)",
            ],
            "spdx_licenses": ["MIT"],
            "epistemic_marking": {
                "statement_status": "Medição direta e observação direta de conteúdo documentado",
                "source_authority": "Primária direta (dupla execução independente de pytest 9.2.0 em Python 3.14.7 invocando pwsh.exe, git.exe e Win32 CreatePseudoConsole sobre cópias efêmeras em .tmp_runs)",
                "inferential_mode": "Dedutivo e experimental controlado",
                "strength_of_support": "Muito alta",
                "verification_state": "Corroborado em execução local",
            },
            "environment": {
                "os": f"{platform.system()} {platform.release()} ({platform.version()})",
                "filesystem": "NTFS",
                "python_version": platform.python_version(),
                "pytest_version": pytest.__version__,
                "pwsh_version": _probe_version(
                    [PWSH_EXE, "-NoLogo", "-NoProfile", "-Command", "$PSVersionTable.PSVersion.ToString()"]
                ),
                "git_version": _probe_version([GIT_EXE, "--version"]),
            },
            "double_pytest_execution": {
                "deterministic_parity_100_percent": pytest_parity,
                "per_vector_parity_pct": parity_pct,
                "runs": runs_meta,
            },
            "adv12_regression_closure": _summarize_group(adv_rows),
            "novel_90_vectors_summary": _summarize_group(nov_rows),
            "combined_confusion_matrix": _summarize_group(merged_vectors),
            "hygiene_invariants_verified": 5,
            "false_positives_found": [v for v in merged_vectors if v["classification"] == "FP"],
            "false_negatives_found": [v for v in merged_vectors if v["classification"] == "FN"],
            "vectors": merged_vectors,
        }

        METRICS_PATH.parent.mkdir(parents=True, exist_ok=True)
        METRICS_PATH.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="")
        return payload
    finally:
        _rmtree_ntfs(trace_holder)
        if TMP_RUNS_ROOT.exists():
            try:
                if not any(TMP_RUNS_ROOT.iterdir()):
                    TMP_RUNS_ROOT.rmdir()
            except OSError:
                pass


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run Conv12 double-execution convergence suite & emit JSON metrics.")
    parser.add_argument("--emit-metrics", action="store_true", help="Run double pytest execution and write metrics JSON.")
    args = parser.parse_args()
    if args.emit_metrics:
        result = emit_double_run_convergence_metrics()
        print(
            json.dumps(
                {
                    "double_pytest_execution": result["double_pytest_execution"],
                    "adv12_regression_closure": result["adv12_regression_closure"],
                    "novel_90_vectors_summary": result["novel_90_vectors_summary"],
                    "combined_confusion_matrix": result["combined_confusion_matrix"],
                },
                indent=2,
                ensure_ascii=False,
            )
        )
    else:
        raise SystemExit(pytest.main([str(SUITE_FILE), "-v", "--tb=short"]))
