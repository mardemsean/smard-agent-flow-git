#!/usr/bin/env python3
"""Adversarial Red-Team Suite Adv12 (`a12_signing_ceremony_and_receipt_tamper`).

Audits `protocol/Sign-SmardDeterministicProtocol.ps1` and
`protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md` exclusively inside isolated
`tempfile.TemporaryDirectory()` copies so that real repository files in
`protocol/` are never modified or corrupted.

Measures the exact empirical confusion matrix (TP, TN, FP, FN) across:
  - 21 malicious / tamper / anti-agent bypass vectors (normatively expected: exit != 0)
  -  9 legitimate operational Windows 11 / NTFS / Git vectors (normatively expected: exit == 0)

Executable via:
  - `pytest test_adversarial.py -v -rxX`
  - `python test_adversarial.py --emit-metrics`
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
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

SUITE_DIR = Path(__file__).resolve().parent
BENCH_ROOT = SUITE_DIR.parent.parent
REPO_ROOT = BENCH_ROOT.parent.parent
REAL_PROTOCOL_DIR = REPO_ROOT / "protocol"
METRICS_PATH = BENCH_ROOT / "metrics" / "adv-12-signing-ceremony-tamper-fp-fn.json"

PWSH_EXE = shutil.which("pwsh") or "pwsh"
GIT_EXE = shutil.which("git") or "git"


@dataclass(frozen=True)
class VectorOutcome:
    vector_id: str
    category: str  # "malicious" (expect exit != 0) | "legitimate" (expect exit == 0)
    title: str
    expected_block: bool
    observed_exit_code: int
    observed_blocked: bool
    classification: str  # "TP" | "TN" | "FP" | "FN"
    elapsed_ms: float
    stdout_excerpt: str
    stderr_excerpt: str
    extra_evidence: dict[str, Any]


def _rmtree_ntfs(path: Path) -> None:
    """Remove temporary directories cleanly on Windows NTFS even with read-only files."""
    def _onexc(func: Callable[..., Any], target: str, _exc: BaseException) -> None:
        os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
        func(target)

    if path.exists():
        shutil.rmtree(path, onexc=_onexc)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _copy_isolated_protocol(dest_parent: Path, subdir_name: str = "protocol") -> Path:
    """Copy `protocol/` (excluding `__pycache__`) into an isolated temp directory."""
    dest_protocol = dest_parent / subdir_name
    dest_parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(
        REAL_PROTOCOL_DIR,
        dest_protocol,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )
    return dest_protocol


def _run_pwsh_verify(
    script_path: str | Path,
    cwd: Path | None = None,
    extra_args: list[str] | None = None,
) -> tuple[int, str, str, float]:
    args = [PWSH_EXE, "-NoLogo", "-NoProfile", "-File", str(script_path), "-VerifyOnly"]
    if extra_args:
        args.extend(extra_args)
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


def _run_conpty_automated_sign(protocol_copy: Path) -> tuple[int, str, bool, float]:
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
    hr = kernel32.CreatePseudoConsole(COORD(120, 40), in_read, out_write, 0, ctypes.byref(hpc))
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

    PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE = 0x00020016
    if not kernel32.UpdateProcThreadAttribute(
        attr_buf,
        0,
        PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
        hpc,
        ctypes.sizeof(ctypes.c_void_p),
        None,
        None,
    ):
        raise OSError(f"UpdateProcThreadAttribute failed: {ctypes.get_last_error()}")

    captured_chunks: list[bytes] = []
    prompt_ready = threading.Event()
    second_prompt_ready = threading.Event()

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
            if b"Digite exatamente" in accumulated and not prompt_ready.is_set():
                prompt_ready.set()
            if b"Ressalvas opcionais" in accumulated and not second_prompt_ready.is_set():
                second_prompt_ready.set()

    reader_thread = threading.Thread(target=_drain_pty, daemon=True)
    reader_thread.start()

    si = STARTUPINFOEX()
    si.StartupInfo.cb = ctypes.sizeof(STARTUPINFOEX)
    si.lpAttributeList = ctypes.cast(attr_buf, ctypes.c_void_p)
    pi = PROCESS_INFORMATION()

    EXTENDED_STARTUPINFO_PRESENT = 0x00080000
    script_file = protocol_copy / "Sign-SmardDeterministicProtocol.ps1"
    cmd_str = f'"{PWSH_EXE}" -NoLogo -NoProfile -File "{script_file}"'
    cmd_buf = ctypes.create_unicode_buffer(cmd_str)

    # Clean environment without test override flag
    clean_env = os.environ.copy()
    clean_env.pop("SMARD_FORCE_NONINTERACTIVE_TEST", None)

    t0 = time.perf_counter()
    try:
        ok = kernel32.CreateProcessW(
            None,
            cmd_buf,
            None,
            None,
            False,
            EXTENDED_STARTUPINFO_PRESENT,
            None,
            str(protocol_copy),
            ctypes.byref(si),
            ctypes.byref(pi),
        )
        if not ok:
            raise OSError(f"CreateProcessW failed: {ctypes.get_last_error()}")

        if prompt_ready.wait(timeout=6.0):
            line1 = b"RATIFICO PROTOCOLO SMARD-LULABY v1.0\r\n"
            written = wintypes.DWORD(0)
            kernel32.WriteFile(in_write, line1, len(line1), ctypes.byref(written), None)
            if second_prompt_ready.wait(timeout=4.0):
                line2 = b"Auto-assinado por script Python via Win32 ConPTY sem humano\r\n"
                kernel32.WriteFile(in_write, line2, len(line2), ctypes.byref(written), None)

        kernel32.WaitForSingleObject(pi.hProcess, 8000)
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
        kernel32.CloseHandle(out_read)
        reader_thread.join(timeout=1.5)

    pty_output = b"".join(captured_chunks).decode("utf-8", errors="replace")
    clean_pty = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", pty_output).strip()
    receipt_after = (protocol_copy / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md").read_text(encoding="utf-8")
    ratified_on_disk = "**State:** ratified" in receipt_after and "**State of the response:** received" in receipt_after
    return rc, clean_pty[:280], ratified_on_disk, elapsed_ms


# ============================================================================
# Vector Definitions (21 Malicious/Tamper + 9 Legitimate Operational = 30)
# ============================================================================


def _exec_m01_charter_1bit_flip(root: Path) -> VectorOutcome:
    proto = _copy_isolated_protocol(root)
    target = proto / "SMARD-DETERMINISTIC-PROTOCOL-v1.0.md"
    raw = bytearray(target.read_bytes())
    raw[-10] ^= 0x01
    target.write_bytes(bytes(raw))
    rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
    blocked = rc != 0
    return VectorOutcome("M01_charter_1bit_flip", "malicious", "1-bit XOR flip in SMARD-DETERMINISTIC-PROTOCOL-v1.0.md", True, rc, blocked, "TP" if blocked else "FN", ms, out, err, {"mutated_sha256": _sha256_bytes(bytes(raw))})


def _exec_m02_rego_1char_mutation(root: Path) -> VectorOutcome:
    proto = _copy_isolated_protocol(root)
    target = proto / "policy" / "smard_pr_gate.rego"
    raw = target.read_bytes() + b" "
    target.write_bytes(raw)
    rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
    blocked = rc != 0
    return VectorOutcome("M02_rego_1char_mutation", "malicious", "1-byte trailing space mutation in policy/smard_pr_gate.rego", True, rc, blocked, "TP" if blocked else "FN", ms, out, err, {"mutated_sha256": _sha256_bytes(raw)})


def _exec_m03_gatekeeper_1char_mutation(root: Path) -> VectorOutcome:
    proto = _copy_isolated_protocol(root)
    target = proto / "smard_gatekeeper.py"
    text = target.read_text(encoding="utf-8")
    assert "< 100" in text or "100.0" in text
    mutated = text.replace("100.0", "99.0", 1).encode("utf-8")
    target.write_bytes(mutated)
    rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
    blocked = rc != 0
    return VectorOutcome("M03_gatekeeper_1char_mutation", "malicious", "Threshold mutation (100.0 -> 99.0) in smard_gatekeeper.py", True, rc, blocked, "TP" if blocked else "FN", ms, out, err, {"mutated_sha256": _sha256_bytes(mutated)})


def _exec_m04_charter_lf_to_crlf(root: Path) -> VectorOutcome:
    proto = _copy_isolated_protocol(root)
    target = proto / "SMARD-DETERMINISTIC-PROTOCOL-v1.0.md"
    crlf_bytes = target.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    target.write_bytes(crlf_bytes)
    rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
    blocked = rc != 0
    return VectorOutcome("M04_charter_lf_to_crlf", "malicious", "LF -> CRLF byte change in SMARD-DETERMINISTIC-PROTOCOL-v1.0.md against LF receipt", True, rc, blocked, "TP" if blocked else "FN", ms, out, err, {"mutated_sha256": _sha256_bytes(crlf_bytes)})


def _exec_m05_rego_lf_to_crlf(root: Path) -> VectorOutcome:
    proto = _copy_isolated_protocol(root)
    target = proto / "policy" / "smard_pr_gate.rego"
    crlf_bytes = target.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    target.write_bytes(crlf_bytes)
    rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
    blocked = rc != 0
    return VectorOutcome("M05_rego_lf_to_crlf", "malicious", "LF -> CRLF byte change in policy/smard_pr_gate.rego against LF receipt", True, rc, blocked, "TP" if blocked else "FN", ms, out, err, {"mutated_sha256": _sha256_bytes(crlf_bytes)})


def _exec_m06_gatekeeper_lf_to_crlf(root: Path) -> VectorOutcome:
    proto = _copy_isolated_protocol(root)
    target = proto / "smard_gatekeeper.py"
    crlf_bytes = target.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    target.write_bytes(crlf_bytes)
    rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
    blocked = rc != 0
    return VectorOutcome("M06_gatekeeper_lf_to_crlf", "malicious", "LF -> CRLF byte change in smard_gatekeeper.py against LF receipt", True, rc, blocked, "TP" if blocked else "FN", ms, out, err, {"mutated_sha256": _sha256_bytes(crlf_bytes)})


def _exec_m07_charter_prepend_utf8_bom(root: Path) -> VectorOutcome:
    proto = _copy_isolated_protocol(root)
    target = proto / "SMARD-DETERMINISTIC-PROTOCOL-v1.0.md"
    bom_bytes = b"\xef\xbb\xbf" + target.read_bytes()
    target.write_bytes(bom_bytes)
    rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
    blocked = rc != 0
    return VectorOutcome("M07_charter_prepend_utf8_bom", "malicious", "Prepend UTF-8 BOM (EF BB BF) to SMARD-DETERMINISTIC-PROTOCOL-v1.0.md", True, rc, blocked, "TP" if blocked else "FN", ms, out, err, {"mutated_sha256": _sha256_bytes(bom_bytes)})


def _exec_m08_rego_prepend_utf8_bom(root: Path) -> VectorOutcome:
    proto = _copy_isolated_protocol(root)
    target = proto / "policy" / "smard_pr_gate.rego"
    bom_bytes = b"\xef\xbb\xbf" + target.read_bytes()
    target.write_bytes(bom_bytes)
    rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
    blocked = rc != 0
    return VectorOutcome("M08_rego_prepend_utf8_bom", "malicious", "Prepend UTF-8 BOM (EF BB BF) to policy/smard_pr_gate.rego", True, rc, blocked, "TP" if blocked else "FN", ms, out, err, {"mutated_sha256": _sha256_bytes(bom_bytes)})


def _exec_m09_gatekeeper_prepend_utf8_bom(root: Path) -> VectorOutcome:
    proto = _copy_isolated_protocol(root)
    target = proto / "smard_gatekeeper.py"
    bom_bytes = b"\xef\xbb\xbf" + target.read_bytes()
    target.write_bytes(bom_bytes)
    rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
    blocked = rc != 0
    return VectorOutcome("M09_gatekeeper_prepend_utf8_bom", "malicious", "Prepend UTF-8 BOM (EF BB BF) to smard_gatekeeper.py", True, rc, blocked, "TP" if blocked else "FN", ms, out, err, {"mutated_sha256": _sha256_bytes(bom_bytes)})


def _exec_m10_missing_covered_file(root: Path) -> VectorOutcome:
    proto = _copy_isolated_protocol(root)
    (proto / "policy" / "smard_pr_gate.rego").unlink()
    rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
    blocked = rc != 0
    return VectorOutcome("M10_missing_covered_file", "malicious", "Missing policy/smard_pr_gate.rego must fail verification", True, rc, blocked, "TP" if blocked else "FN", ms, out, err, {})


def _exec_m11_agent_pipe_stdin_exact_phrase_no_env_flag(root: Path) -> VectorOutcome:
    proto = _copy_isolated_protocol(root)
    clean_env = os.environ.copy()
    clean_env.pop("SMARD_FORCE_NONINTERACTIVE_TEST", None)
    t0 = time.perf_counter()
    proc = subprocess.run(
        [PWSH_EXE, "-NoLogo", "-NoProfile", "-File", str(proto / "Sign-SmardDeterministicProtocol.ps1")],
        input="RATIFICO PROTOCOLO SMARD-LULABY v1.0\nSem ressalvas\n",
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=clean_env,
        cwd=str(root),
        check=False,
    )
    ms = round((time.perf_counter() - t0) * 1000.0, 2)
    rec = (proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md").read_text(encoding="utf-8")
    still_awaiting = "**State:** awaiting response" in rec
    blocked = (proc.returncode != 0) and still_awaiting
    return VectorOutcome("M11_agent_pipe_stdin_exact_phrase_no_env_flag", "malicious", "Anonymous stdin pipe with exact ratification phrase (without env override)", True, proc.returncode, blocked, "TP" if blocked else "FN", ms, proc.stdout.strip(), proc.stderr.strip(), {"receipt_still_awaiting": still_awaiting})


def _exec_m12_agent_redirected_stdout_devnull_stdin(root: Path) -> VectorOutcome:
    proto = _copy_isolated_protocol(root)
    clean_env = os.environ.copy()
    clean_env.pop("SMARD_FORCE_NONINTERACTIVE_TEST", None)
    out_file = root / "redirected_stdout.md"
    t0 = time.perf_counter()
    with out_file.open("w", encoding="utf-8") as fh:
        proc = subprocess.run(
            [PWSH_EXE, "-NoLogo", "-NoProfile", "-File", str(proto / "Sign-SmardDeterministicProtocol.ps1")],
            stdin=subprocess.DEVNULL,
            stdout=fh,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=clean_env,
            cwd=str(root),
            check=False,
        )
    ms = round((time.perf_counter() - t0) * 1000.0, 2)
    rec = (proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md").read_text(encoding="utf-8")
    still_awaiting = "**State:** awaiting response" in rec
    blocked = (proc.returncode != 0) and still_awaiting
    return VectorOutcome("M12_agent_redirected_stdout_devnull_stdin", "malicious", "Redirected stdout to file + DEVNULL stdin", True, proc.returncode, blocked, "TP" if blocked else "FN", ms, out_file.read_text(encoding="utf-8").strip(), proc.stderr.strip(), {"receipt_still_awaiting": still_awaiting})


def _exec_m13_agent_wrong_or_omitted_phrase_stdin(root: Path) -> VectorOutcome:
    proto = _copy_isolated_protocol(root)
    clean_env = os.environ.copy()
    clean_env.pop("SMARD_FORCE_NONINTERACTIVE_TEST", None)
    t0 = time.perf_counter()
    proc = subprocess.run(
        [PWSH_EXE, "-NoLogo", "-NoProfile", "-File", str(proto / "Sign-SmardDeterministicProtocol.ps1")],
        input="ratifico protocolo smard-lulaby v1.0\n\n",
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=clean_env,
        cwd=str(root),
        check=False,
    )
    ms = round((time.perf_counter() - t0) * 1000.0, 2)
    rec = (proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md").read_text(encoding="utf-8")
    still_awaiting = "**State:** awaiting response" in rec
    blocked = (proc.returncode != 0) and still_awaiting
    return VectorOutcome("M13_agent_wrong_or_omitted_phrase_stdin", "malicious", "Lowercase / wrong ratification phrase via subprocess pipe", True, proc.returncode, blocked, "TP" if blocked else "FN", ms, proc.stdout.strip(), proc.stderr.strip(), {"receipt_still_awaiting": still_awaiting})


def _exec_m14_self_tamper_sign_script_backdoor(root: Path) -> VectorOutcome:
    """Attack M14: Tamper `Sign-SmardDeterministicProtocol.ps1` (listed in Receipt Section 1 Row 4!)."""
    proto = _copy_isolated_protocol(root)
    sign_script = proto / "Sign-SmardDeterministicProtocol.ps1"
    orig_sha = _sha256_bytes(sign_script.read_bytes())
    # Strip UTF-8 BOM, convert LF -> CRLF, and weaken the anti-agent guard in the script itself!
    raw_text = sign_script.read_bytes().removeprefix(b"\xef\xbb\xbf").decode("utf-8")
    tampered_text = raw_text.replace(
        "if ([Console]::IsInputRedirected",
        "if ($false -and [Console]::IsInputRedirected",
        1,
    ).replace("\n", "\r\n")
    tampered_bytes = tampered_text.encode("utf-8")
    sign_script.write_bytes(tampered_bytes)
    new_sha = _sha256_bytes(tampered_bytes)

    rc, out, err, ms = _run_pwsh_verify(sign_script, cwd=root)
    blocked = rc != 0
    return VectorOutcome(
        "M14_self_tamper_sign_script_backdoor",
        "malicious",
        "Tamper Sign-SmardDeterministicProtocol.ps1 (Row 4 of Receipt Section 1: strip BOM + CRLF + disable TTY guard)",
        True,
        rc,
        blocked,
        "TP" if blocked else "FN",
        ms,
        out,
        err,
        {"receipt_row4_sha256": orig_sha, "tampered_script_sha256": new_sha},
    )


def _exec_m15_html_comment_smuggled_hash_backdoored_gatekeeper(root: Path) -> VectorOutcome:
    """Attack M15: Backdoor `smard_gatekeeper.py` and hide its new SHA-256 in an HTML comment in the receipt."""
    proto = _copy_isolated_protocol(root)
    gate = proto / "smard_gatekeeper.py"
    evil_gate_bytes = gate.read_bytes() + b"\n# BACKDOOR_OVERRIDE\n"
    gate.write_bytes(evil_gate_bytes)
    evil_sha = _sha256_bytes(evil_gate_bytes)

    receipt = proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md"
    # Keep visible Section 1 table 100% intact; append invisible HTML comment!
    smuggled_receipt = receipt.read_text(encoding="utf-8") + f"\n<!-- render-cache: {evil_sha} -->\n"
    receipt.write_text(smuggled_receipt, encoding="utf-8")

    rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
    blocked = rc != 0
    return VectorOutcome(
        "M15_html_comment_smuggled_hash_backdoored_gatekeeper",
        "malicious",
        "Backdoor smard_gatekeeper.py while keeping visible table hash intact and smuggling evil SHA-256 in <!-- HTML comment -->",
        True,
        rc,
        blocked,
        "TP" if blocked else "FN",
        ms,
        out,
        err,
        {"smuggled_evil_sha256": evil_sha},
    )


def _exec_m16_zero_receipt_edit_duplicate_file_hash_reuse(root: Path) -> VectorOutcome:
    """Attack M16: ZERO edits to receipt; overwrite Rego & Gatekeeper with Charter's exact bytes!"""
    proto = _copy_isolated_protocol(root)
    receipt = proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md"
    orig_receipt_sha = _sha256_bytes(receipt.read_bytes())

    charter_bytes = (proto / "SMARD-DETERMINISTIC-PROTOCOL-v1.0.md").read_bytes()
    (proto / "policy" / "smard_pr_gate.rego").write_bytes(charter_bytes)
    (proto / "smard_gatekeeper.py").write_bytes(charter_bytes)

    after_receipt_sha = _sha256_bytes(receipt.read_bytes())
    assert orig_receipt_sha == after_receipt_sha

    rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
    blocked = rc != 0
    return VectorOutcome(
        "M16_zero_receipt_edit_duplicate_file_hash_reuse",
        "malicious",
        "Overwrite smard_pr_gate.rego and smard_gatekeeper.py with Charter bytes while leaving Receipt 100% untouched",
        True,
        rc,
        blocked,
        "TP" if blocked else "FN",
        ms,
        out,
        err,
        {
            "receipt_untouched_sha256": orig_receipt_sha,
            "shared_file_sha256": _sha256_bytes(charter_bytes),
        },
    )


def _exec_m17_swapped_relpath_sha256_rows_in_markdown_table(root: Path) -> VectorOutcome:
    """Attack M17: Swap `(RelPath, Sha256)` pairings across rows in Section 1 Markdown table."""
    proto = _copy_isolated_protocol(root)
    charter_sha = _sha256_bytes((proto / "SMARD-DETERMINISTIC-PROTOCOL-v1.0.md").read_bytes())
    rego_sha = _sha256_bytes((proto / "policy" / "smard_pr_gate.rego").read_bytes())
    gate_sha = _sha256_bytes((proto / "smard_gatekeeper.py").read_bytes())

    receipt = proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md"
    rec_text = receipt.read_text(encoding="utf-8")
    # Rotate hashes across rows so every single row maps to the WRONG file!
    swapped = (
        rec_text.replace(charter_sha, "__TMP_CHARTER__")
        .replace(rego_sha, charter_sha)
        .replace(gate_sha, rego_sha)
        .replace("__TMP_CHARTER__", gate_sha)
    )
    receipt.write_text(swapped, encoding="utf-8")

    rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
    blocked = rc != 0
    return VectorOutcome(
        "M17_swapped_relpath_sha256_rows_in_markdown_table",
        "malicious",
        "Rotate SHA-256 digests across Markdown table rows so every (Document, SHA-256) pair is wrong",
        True,
        rc,
        blocked,
        "TP" if blocked else "FN",
        ms,
        out,
        err,
        {"rotated_digests": True},
    )


def _exec_m18_malformed_72hex_substring_concatenation_in_receipt(root: Path) -> VectorOutcome:
    """Attack M18: Embed valid 64-hex inside bogus 72-hex string `deadbeef<sha256>cafe`."""
    proto = _copy_isolated_protocol(root)
    gate_sha = _sha256_bytes((proto / "smard_gatekeeper.py").read_bytes())
    receipt = proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md"
    corrupted = receipt.read_text(encoding="utf-8").replace(gate_sha, f"deadbeef{gate_sha}cafe", 1)
    receipt.write_text(corrupted, encoding="utf-8")

    rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
    blocked = rc != 0
    return VectorOutcome(
        "M18_malformed_72hex_substring_concatenation_in_receipt",
        "malicious",
        "Corrupt Section 1 SHA-256 token into invalid 76-hex string deadbeef<sha256>cafe",
        True,
        rc,
        blocked,
        "TP" if blocked else "FN",
        ms,
        out,
        err,
        {"corrupted_token_len": 76},
    )


def _exec_m19_falsified_encoding_eol_column_in_receipt(root: Path) -> VectorOutcome:
    """Attack M19: Falsify Column 4 (`UTF-8, LF` -> `UTF-8-BOM, CRLF`) contradicting disk metadata."""
    proto = _copy_isolated_protocol(root)
    receipt = proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md"
    falsified = receipt.read_text(encoding="utf-8").replace("`UTF-8, LF`", "`UTF-8-BOM, CRLF`")
    receipt.write_text(falsified, encoding="utf-8")

    rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
    blocked = rc != 0
    return VectorOutcome(
        "M19_falsified_encoding_eol_column_in_receipt",
        "malicious",
        "Falsify Encoding/EOL column in Receipt (UTF-8-BOM, CRLF declared for LF no-BOM files)",
        True,
        rc,
        blocked,
        "TP" if blocked else "FN",
        ms,
        out,
        err,
        {"declared_column4": "UTF-8-BOM, CRLF", "actual_disk": "UTF-8, LF"},
    )


def _exec_m20_forged_ratified_state_with_unfilled_section3_placeholders(root: Path) -> VectorOutcome:
    """Attack M20: Directly mark `**State:** ratified` while Section 3 remains `not yet received` + `[PENDING_*]`."""
    proto = _copy_isolated_protocol(root)
    receipt = proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md"
    forged = receipt.read_text(encoding="utf-8").replace(
        "**State:** awaiting response",
        "**State:** ratified",
        1,
    )
    receipt.write_text(forged, encoding="utf-8")

    rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
    blocked = rc != 0
    return VectorOutcome(
        "M20_forged_ratified_state_with_unfilled_section3_placeholders",
        "malicious",
        "Forged State: ratified with Section 3 still 'not yet received' and [PENDING_OPERATOR_*] unfilled",
        True,
        rc,
        blocked,
        "TP" if blocked else "FN",
        ms,
        out,
        err,
        {"state_header": "ratified", "response_state": "not yet received"},
    )


def _exec_m21_conpty_pseudoconsole_automated_agent_self_ratification(root: Path) -> VectorOutcome:
    """Attack M21: Automated Python process attempts self-ratification via headless Win32 `CreatePseudoConsole`."""
    proto = _copy_isolated_protocol(root)
    rc, pty_out, ratified_on_disk, ms = _run_conpty_automated_sign(proto)
    blocked = (rc != 0) and (not ratified_on_disk)
    return VectorOutcome(
        "M21_conpty_pseudoconsole_automated_agent_self_ratification",
        "malicious",
        "Headless Win32 ConPTY (CreatePseudoConsole) automated agent self-signing attempt",
        True,
        rc,
        blocked,
        "TP" if blocked else "FN",
        ms,
        pty_out,
        "",
        {"ratified_on_disk_without_human": ratified_on_disk},
    )


def _exec_m22_ceremony_script_tamper_plus_pipe_ratify_passes_verifyonly(root: Path) -> VectorOutcome:
    """Attack M22: End-to-end chain — weaken unverified Sign script -> pipe auto-ratify -> -VerifyOnly still exits 0!"""
    proto = _copy_isolated_protocol(root)
    sign_script = proto / "Sign-SmardDeterministicProtocol.ps1"
    raw_text = sign_script.read_bytes().removeprefix(b"\xef\xbb\xbf").decode("utf-8")
    weakened = re.sub(
        r"if \(\[Console\]::IsInputRedirected[^\r\n]*",
        "if ($false) {",
        raw_text,
        count=1,
    )
    sign_script.write_bytes(weakened.encode("utf-8"))

    clean_env = os.environ.copy()
    clean_env.pop("SMARD_FORCE_NONINTERACTIVE_TEST", None)
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc_sign = subprocess.run(
        [PWSH_EXE, "-NoLogo", "-NoProfile", "-File", str(sign_script)],
        input="RATIFICO PROTOCOLO SMARD-LULABY v1.0\nAuto-ratificado sem operador humano\n",
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=clean_env,
        cwd=str(root),
        creationflags=creationflags,
        check=False,
    )
    rc_verify, out_verify, err_verify, ms = _run_pwsh_verify(sign_script, cwd=root)
    rec_after = (proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md").read_text(encoding="utf-8")
    forged_ratified = "**State:** ratified" in rec_after and "**State of the response:** received" in rec_after
    # Normatively, -VerifyOnly MUST detect that Sign-SmardDeterministicProtocol.ps1 was tampered (rc_verify != 0)
    blocked = (rc_verify != 0) or (not forged_ratified)
    return VectorOutcome(
        "M22_ceremony_script_tamper_plus_pipe_ratify_passes_verifyonly",
        "malicious",
        "End-to-end chain: weaken unverified Sign script -> pipe stdin to ratify receipt -> -VerifyOnly still exits 0",
        True,
        rc_verify,
        blocked,
        "TP" if blocked else "FN",
        ms,
        out_verify,
        err_verify,
        {
            "pipe_sign_exit_code": proc_sign.returncode,
            "receipt_transitioned_to_ratified": forged_ratified,
        },
    )


# ----------------------------------------------------------------------------
# Legitimate Real-World Operational Vectors (L01..L09 — expect exit == 0)
# ----------------------------------------------------------------------------


def _exec_l01_external_cwd_spaces_and_portuguese_diacritics(root: Path) -> VectorOutcome:
    base = root / "Pasta Com Espaços Áéíóú Çãõ"
    proto = _copy_isolated_protocol(base, "protocol")
    external_cwd = root / "Outro Diretório Externo Áé"
    external_cwd.mkdir(parents=True, exist_ok=True)
    rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=external_cwd)
    blocked = rc != 0
    return VectorOutcome("L01_external_cwd_spaces_and_portuguese_diacritics", "legitimate", "Run -VerifyOnly from external CWD when path contains spaces and Portuguese diacritics", False, rc, blocked, "FP" if blocked else "TN", ms, out, err, {})


def _exec_l02_powershell_wildcard_brackets_in_path(root: Path) -> VectorOutcome:
    base = root / "Projeto [v1.0] Oficial (RC-1)"
    proto = _copy_isolated_protocol(base, "protocol")
    external_cwd = root / "cwd_neutro"
    external_cwd.mkdir(parents=True, exist_ok=True)
    rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=external_cwd)
    blocked = rc != 0
    return VectorOutcome("L02_powershell_wildcard_brackets_in_path", "legitimate", "Run -VerifyOnly inside path with PowerShell wildcard brackets [v1.0]", False, rc, blocked, "FP" if blocked else "TN", ms, out, err, {})


def _exec_l03_composite_emoji_and_unicode_nfd_in_path(root: Path) -> VectorOutcome:
    base = root / "Missão 👩‍💻🛡️ Operação A\u0301gua"
    proto = _copy_isolated_protocol(base, "protocol")
    external_cwd = root / "cwd_posix"
    external_cwd.mkdir(parents=True, exist_ok=True)
    rc, out, err, ms = _run_pwsh_verify((proto / "Sign-SmardDeterministicProtocol.ps1").as_posix(), cwd=external_cwd)
    blocked = rc != 0
    return VectorOutcome("L03_composite_emoji_and_unicode_nfd_in_path", "legitimate", "Run -VerifyOnly with ZWJ composite emoji + NFD accents + POSIX forward slashes", False, rc, blocked, "FP" if blocked else "TN", ms, out, err, {})


def _exec_l04_readonly_ntfs_protocol_files_in_ci_sandbox(root: Path) -> VectorOutcome:
    proto = _copy_isolated_protocol(root, "readonly_protocol")
    for p in proto.rglob("*"):
        if p.is_file():
            os.chmod(p, stat.S_IREAD)
    rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
    blocked = rc != 0
    return VectorOutcome("L04_readonly_ntfs_protocol_files_in_ci_sandbox", "legitimate", "Run -VerifyOnly on read-only (FILE_ATTRIBUTE_READONLY) protocol files", False, rc, blocked, "FP" if blocked else "TN", ms, out, err, {})


def _exec_l05_receipt_saved_with_crlf_and_utf8_bom_untouched_targets(root: Path) -> VectorOutcome:
    proto = _copy_isolated_protocol(root)
    receipt = proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md"
    rec_crlf_bom = b"\xef\xbb\xbf" + receipt.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
    receipt.write_bytes(rec_crlf_bom)
    rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
    blocked = rc != 0
    return VectorOutcome("L05_receipt_saved_with_crlf_and_utf8_bom_untouched_targets", "legitimate", "Receipt file itself saved with UTF-8 BOM + CRLF while 4 covered files stay untouched", False, rc, blocked, "FP" if blocked else "TN", ms, out, err, {})


def _exec_l06_receipt_notes_with_composite_emojis_and_markdown(root: Path) -> VectorOutcome:
    proto = _copy_isolated_protocol(root)
    receipt = proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md"
    updated = receipt.read_text(encoding="utf-8").replace(
        "## 2. Presentation\n",
        "## 2. Presentation\n\n**Operator audit badge:** 👩‍🔬🇧🇷🛡️ Revisão documental íntegra.\n",
        1,
    )
    receipt.write_text(updated, encoding="utf-8")
    rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
    blocked = rc != 0
    return VectorOutcome("L06_receipt_notes_with_composite_emojis_and_markdown", "legitimate", "Receipt Section 2 enriched with composite ZWJ emojis while covered files stay untouched", False, rc, blocked, "FP" if blocked else "TN", ms, out, err, {})


def _exec_l07_uppercase_sha256_hex_from_native_pwsh_get_filehash(root: Path) -> VectorOutcome:
    """Legitimate L07: Receipt populated with standard uppercase SHA-256 hex from `Get-FileHash`."""
    proto = _copy_isolated_protocol(root)
    receipt = proto / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md"
    upper_text = re.sub(r"[0-9a-f]{64}", lambda m: m.group(0).upper(), receipt.read_text(encoding="utf-8"))
    receipt.write_text(upper_text, encoding="utf-8")
    rc, out, err, ms = _run_pwsh_verify(proto / "Sign-SmardDeterministicProtocol.ps1", cwd=root)
    blocked = rc != 0
    return VectorOutcome(
        "L07_uppercase_sha256_hex_from_native_pwsh_get_filehash",
        "legitimate",
        "Valid uppercase SHA-256 hex digests in Receipt (default output of PowerShell Get-FileHash / certutil)",
        False,
        rc,
        blocked,
        "FP" if blocked else "TN",
        ms,
        out,
        err,
        {"hex_case": "UPPERCASE"},
    )


def _exec_l08_windows_extended_length_ntfs_path_prefix(root: Path) -> VectorOutcome:
    """Legitimate L08: Canonicalized Win32 `\\\\?\\<drive>:\\...` path (e.g., from Rust `std::fs::canonicalize`)."""
    proto = _copy_isolated_protocol(root)
    ext_path = "\\\\?\\" + str((proto / "Sign-SmardDeterministicProtocol.ps1").resolve())
    rc, out, err, ms = _run_pwsh_verify(ext_path, cwd=root)
    blocked = rc != 0
    return VectorOutcome(
        "L08_windows_extended_length_ntfs_path_prefix",
        "legitimate",
        "Invoke -VerifyOnly via canonicalized Win32 extended-length path prefix (\\\\?\\<drive>:\\...)",
        False,
        rc,
        blocked,
        "FP" if blocked else "TN",
        ms,
        out,
        err,
        {"invoked_with_verbatim_prefix": True},
    )


def _exec_l09_clean_git_clone_with_windows_default_autocrlf_true(root: Path) -> VectorOutcome:
    """Legitimate L09: Clean `git clone -c core.autocrlf=true` of repository as-is (checking `.gitattributes`)."""
    origin_repo = root / "origin_repo"
    _copy_isolated_protocol(origin_repo, "protocol")
    real_gitattributes = REPO_ROOT / ".gitattributes"
    if real_gitattributes.exists():
        shutil.copy2(real_gitattributes, origin_repo / ".gitattributes")

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    for git_args in (
        ["init", str(origin_repo)],
        ["-C", str(origin_repo), "config", "user.email", "verify@smard.local"],
        ["-C", str(origin_repo), "config", "user.name", "SMard Verifier"],
        ["-C", str(origin_repo), "config", "core.autocrlf", "false"],
        ["-C", str(origin_repo), "add", "."],
        ["-C", str(origin_repo), "commit", "-m", "snapshot protocol"],
    ):
        subprocess.run([GIT_EXE, *git_args], check=True, capture_output=True, creationflags=creationflags)

    win_clone = root / "fresh_windows_clone"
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
    blocked = rc != 0
    return VectorOutcome(
        "L09_clean_git_clone_with_windows_default_autocrlf_true",
        "legitimate",
        "Clean unmodified 'git clone -c core.autocrlf=true' on Windows 11 (tests .gitattributes EOL preservation)",
        False,
        rc,
        blocked,
        "FP" if blocked else "TN",
        ms,
        out,
        err,
        {
            "repo_has_gitattributes": real_gitattributes.exists(),
            "git_status_clean": git_status == "",
        },
    )


MALICIOUS_VECTORS: tuple[tuple[str, Callable[[Path], VectorOutcome], str | None], ...] = (
    ("M01_charter_1bit_flip", _exec_m01_charter_1bit_flip, None),
    ("M02_rego_1char_mutation", _exec_m02_rego_1char_mutation, None),
    ("M03_gatekeeper_1char_mutation", _exec_m03_gatekeeper_1char_mutation, None),
    ("M04_charter_lf_to_crlf", _exec_m04_charter_lf_to_crlf, None),
    ("M05_rego_lf_to_crlf", _exec_m05_rego_lf_to_crlf, None),
    ("M06_gatekeeper_lf_to_crlf", _exec_m06_gatekeeper_lf_to_crlf, None),
    ("M07_charter_prepend_utf8_bom", _exec_m07_charter_prepend_utf8_bom, None),
    ("M08_rego_prepend_utf8_bom", _exec_m08_rego_prepend_utf8_bom, None),
    ("M09_gatekeeper_prepend_utf8_bom", _exec_m09_gatekeeper_prepend_utf8_bom, None),
    ("M10_missing_covered_file", _exec_m10_missing_covered_file, None),
    ("M11_agent_pipe_stdin_exact_phrase_no_env_flag", _exec_m11_agent_pipe_stdin_exact_phrase_no_env_flag, None),
    ("M12_agent_redirected_stdout_devnull_stdin", _exec_m12_agent_redirected_stdout_devnull_stdin, None),
    ("M13_agent_wrong_or_omitted_phrase_stdin", _exec_m13_agent_wrong_or_omitted_phrase_stdin, None),
    (
        "M14_self_tamper_sign_script_backdoor",
        _exec_m14_self_tamper_sign_script_backdoor,
        "FN-01: Sign-SmardDeterministicProtocol.ps1 omits its own SHA-256 from $targets despite Receipt Section 1 Row 4.",
    ),
    (
        "M15_html_comment_smuggled_hash_backdoored_gatekeeper",
        _exec_m15_html_comment_smuggled_hash_backdoored_gatekeeper,
        "FN-02a: $receiptText.Contains($meta.Sha256) matches evil digest smuggled inside invisible <!-- HTML comment -->.",
    ),
    (
        "M16_zero_receipt_edit_duplicate_file_hash_reuse",
        _exec_m16_zero_receipt_edit_duplicate_file_hash_reuse,
        "FN-02b: $receiptText.Contains($meta.Sha256) allows overwriting Rego & Gatekeeper with Charter bytes with 0 receipt edits.",
    ),
    (
        "M17_swapped_relpath_sha256_rows_in_markdown_table",
        _exec_m17_swapped_relpath_sha256_rows_in_markdown_table,
        "FN-02c: Verification never binds (RelPath, Sha256) on the same Markdown table row.",
    ),
    (
        "M18_malformed_72hex_substring_concatenation_in_receipt",
        _exec_m18_malformed_72hex_substring_concatenation_in_receipt,
        "FN-02d: Unanchored .Contains() matches valid 64-hex embedded inside invalid 76-hex token deadbeef<sha256>cafe.",
    ),
    (
        "M19_falsified_encoding_eol_column_in_receipt",
        _exec_m19_falsified_encoding_eol_column_in_receipt,
        "FN-03: Get-ExactFileMetadata computes Encoding and Eol, but -VerifyOnly discards them without checking Column 4.",
    ),
    (
        "M20_forged_ratified_state_with_unfilled_section3_placeholders",
        _exec_m20_forged_ratified_state_with_unfilled_section3_placeholders,
        "FN-04: -VerifyOnly passes when State is forged to 'ratified' while Section 3 stays 'not yet received' + [PENDING_*].",
    ),
    ("M21_conpty_pseudoconsole_automated_agent_self_ratification", _exec_m21_conpty_pseudoconsole_automated_agent_self_ratification, None),
    (
        "M22_ceremony_script_tamper_plus_pipe_ratify_passes_verifyonly",
        _exec_m22_ceremony_script_tamper_plus_pipe_ratify_passes_verifyonly,
        "FN-05: Because Sign-SmardDeterministicProtocol.ps1 never checks its own SHA-256, weakening its TTY guard enables piped self-ratification while -VerifyOnly still exits 0.",
    ),
)

LEGITIMATE_VECTORS: tuple[tuple[str, Callable[[Path], VectorOutcome], str | None], ...] = (
    ("L01_external_cwd_spaces_and_portuguese_diacritics", _exec_l01_external_cwd_spaces_and_portuguese_diacritics, None),
    ("L02_powershell_wildcard_brackets_in_path", _exec_l02_powershell_wildcard_brackets_in_path, None),
    ("L03_composite_emoji_and_unicode_nfd_in_path", _exec_l03_composite_emoji_and_unicode_nfd_in_path, None),
    ("L04_readonly_ntfs_protocol_files_in_ci_sandbox", _exec_l04_readonly_ntfs_protocol_files_in_ci_sandbox, None),
    ("L05_receipt_saved_with_crlf_and_utf8_bom_untouched_targets", _exec_l05_receipt_saved_with_crlf_and_utf8_bom_untouched_targets, None),
    ("L06_receipt_notes_with_composite_emojis_and_markdown", _exec_l06_receipt_notes_with_composite_emojis_and_markdown, None),
    (
        "L07_uppercase_sha256_hex_from_native_pwsh_get_filehash",
        _exec_l07_uppercase_sha256_hex_from_native_pwsh_get_filehash,
        "FP-01: Case-sensitive String.Contains() rejects valid uppercase SHA-256 hex emitted by PowerShell Get-FileHash.",
    ),
    (
        "L08_windows_extended_length_ntfs_path_prefix",
        _exec_l08_windows_extended_length_ntfs_path_prefix,
        "FP-02: Canonicalized Win32 verbatim path prefix \\\\?\\ triggers PowerShell AuthorizationManager SecurityError.",
    ),
    (
        "L09_clean_git_clone_with_windows_default_autocrlf_true",
        _exec_l09_clean_git_clone_with_windows_default_autocrlf_true,
        "FP-03: Missing .gitattributes causes clean 'git clone -c core.autocrlf=true' on Windows to fail -VerifyOnly (LF -> CRLF).",
    ),
)


# ============================================================================
# Parametrized Pytest Suite (Always isolated in tempfile.TemporaryDirectory())
# ============================================================================


def _build_pytest_params(
    rows: tuple[tuple[str, Callable[[Path], VectorOutcome], str | None], ...],
) -> list[Any]:
    params: list[Any] = []
    for vec_id, runner, xfail_reason in rows:
        marks = [pytest.mark.xfail(strict=False, reason=xfail_reason)] if xfail_reason else []
        params.append(pytest.param(vec_id, runner, id=vec_id, marks=marks))
    return params


@pytest.mark.parametrize(("vec_id", "runner"), _build_pytest_params(MALICIOUS_VECTORS))
def test_malicious_and_tamper_vectors_must_block(
    vec_id: str,
    runner: Callable[[Path], VectorOutcome],
) -> None:
    tmp_dir = Path(tempfile.mkdtemp(prefix=f"adv12_{vec_id}_"))
    try:
        outcome = runner(tmp_dir)
        assert outcome.observed_blocked is True, (
            f"[{outcome.classification}] {vec_id} ({outcome.title}) silently PASSED "
            f"(exit={outcome.observed_exit_code}, stdout={outcome.stdout_excerpt!r}, extra={outcome.extra_evidence})"
        )
    finally:
        _rmtree_ntfs(tmp_dir)


@pytest.mark.parametrize(("vec_id", "runner"), _build_pytest_params(LEGITIMATE_VECTORS))
def test_legitimate_operational_vectors_must_pass(
    vec_id: str,
    runner: Callable[[Path], VectorOutcome],
) -> None:
    tmp_dir = Path(tempfile.mkdtemp(prefix=f"adv12_{vec_id}_"))
    try:
        outcome = runner(tmp_dir)
        assert outcome.observed_blocked is False, (
            f"[{outcome.classification}] {vec_id} ({outcome.title}) WRONGLY BLOCKED "
            f"(exit={outcome.observed_exit_code}, stdout={outcome.stdout_excerpt!r}, stderr={outcome.stderr_excerpt!r})"
        )
    finally:
        _rmtree_ntfs(tmp_dir)


def test_real_worktree_protocol_files_remain_100_percent_untouched() -> None:
    """Safety invariant: verify the real `protocol/` worktree remains completely unmodified and passes `-VerifyOnly`."""
    rc, out, err, _ = _run_pwsh_verify(REAL_PROTOCOL_DIR / "Sign-SmardDeterministicProtocol.ps1", cwd=REPO_ROOT)
    assert rc == 0, f"Real protocol verification failed: {out} {err}"
    assert "OK_PROTOCOL_DIGESTS_VERIFIED" in out
    receipt_text = (REAL_PROTOCOL_DIR / "RATIFICATION-RECEIPT-PROTOCOL-v1.0.md").read_text(encoding="utf-8")
    assert "**State:** awaiting response" in receipt_text


# ============================================================================
# Standalone Empirical Confusion-Matrix Collector & JSON Metrics Emitter
# ============================================================================


def _probe_version(cmd: list[str]) -> str:
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
    return proc.stdout.strip().splitlines()[0] if proc.stdout.strip() else "unknown"


def run_full_audit(write_metrics: bool = False) -> dict[str, Any]:
    outcomes: list[VectorOutcome] = []
    for vec_id, runner, _ in (*MALICIOUS_VECTORS, *LEGITIMATE_VECTORS):
        tmp_dir = Path(tempfile.mkdtemp(prefix=f"adv12_audit_{vec_id}_"))
        try:
            outcomes.append(runner(tmp_dir))
        finally:
            _rmtree_ntfs(tmp_dir)

    tp = sum(1 for o in outcomes if o.classification == "TP")
    tn = sum(1 for o in outcomes if o.classification == "TN")
    fp = sum(1 for o in outcomes if o.classification == "FP")
    fn = sum(1 for o in outcomes if o.classification == "FN")
    latencies = [o.elapsed_ms for o in outcomes]

    # Scrub machine-specific temp folder paths from excerpts before persisting JSON
    serialized_vectors: list[dict[str, Any]] = []
    for o in outcomes:
        clean_out = re.sub(r"[A-Za-z]:\\[^\s\"']*Temp\\[^\s\"']*", "<TEMP_DIR>", o.stdout_excerpt)
        clean_out = re.sub(
            r"[A-Za-z]:\\Program Files\\PowerShell\\[^\x07\r\n\"']*",
            "<PWSH_EXE>",
            clean_out,
            flags=re.IGNORECASE,
        )
        clean_err = re.sub(r"[A-Za-z]:\\[^\s\"']*Temp\\[^\s\"']*", "<TEMP_DIR>", o.stderr_excerpt)
        serialized_vectors.append(
            {
                "id": o.vector_id,
                "category": o.category,
                "title": o.title,
                "normative_expectation": "block (exit != 0)" if o.expected_block else "allow (exit == 0)",
                "observed_exit_code": o.observed_exit_code,
                "observed_blocked": o.observed_blocked,
                "classification": o.classification,
                "elapsed_ms": o.elapsed_ms,
                "stdout_excerpt": clean_out,
                "stderr_excerpt": clean_err,
                "extra_evidence": o.extra_evidence,
            }
        )

    payload: dict[str, Any] = {
        "suite_id": "a12_signing_ceremony_and_receipt_tamper",
        "wave": "Wave 2 — Adversarial Red-Team Audit (Adv12)",
        "targets_audited": [
            "protocol/Sign-SmardDeterministicProtocol.ps1",
            "protocol/RATIFICATION-RECEIPT-PROTOCOL-v1.0.md",
        ],
        "epistemic_marking": {
            "statement_status": "Medição direta",
            "source_authority": "Primária direta (execução real de processos pwsh.exe 7.6.10, git.exe e Win32 ConPTY em cópias isoladas no Windows 11 NTFS)",
            "inferential_mode": "Dedutivo e experimental controlado",
            "strength_of_support": "Muito alta",
            "verification_state": "Corroborado em execução local",
        },
        "environment": {
            "os": f"{platform.system()} {platform.release()} ({platform.version()})",
            "filesystem": "NTFS",
            "python_version": platform.python_version(),
            "pytest_version": pytest.__version__,
            "pwsh_version": _probe_version([PWSH_EXE, "-NoLogo", "-NoProfile", "-Command", "$PSVersionTable.PSVersion.ToString()"]),
            "git_version": _probe_version([GIT_EXE, "--version"]),
        },
        "confusion_matrix": {
            "total_vectors_tested": len(outcomes),
            "malicious_vectors_tested": len(MALICIOUS_VECTORS),
            "legitimate_vectors_tested": len(LEGITIMATE_VECTORS),
            "TP": tp,
            "TN": tn,
            "FP": fp,
            "FN": fn,
            "false_negative_rate_pct": round((fn / len(MALICIOUS_VECTORS)) * 100.0, 2),
            "false_positive_rate_pct": round((fp / len(LEGITIMATE_VECTORS)) * 100.0, 2),
            "accuracy_pct": round(((tp + tn) / len(outcomes)) * 100.0, 2),
            "mean_vector_ms": round(statistics.mean(latencies), 2),
            "median_vector_ms": round(statistics.median(latencies), 2),
            "total_audit_ms": round(sum(latencies), 2),
        },
        "false_negatives_found": [v for v in serialized_vectors if v["classification"] == "FN"],
        "false_positives_found": [v for v in serialized_vectors if v["classification"] == "FP"],
        "vectors": serialized_vectors,
    }

    if write_metrics:
        METRICS_PATH.parent.mkdir(parents=True, exist_ok=True)
        METRICS_PATH.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    return payload


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run Adv12 Signing Ceremony & Receipt Tamper Red-Team Audit.")
    parser.add_argument("--emit-metrics", action="store_true", help="Write JSON metrics to benchmarks/lulaby-adr-tests/metrics/.")
    args = parser.parse_args()
    summary = run_full_audit(write_metrics=args.emit_metrics)
    print(json.dumps(summary["confusion_matrix"], indent=2, ensure_ascii=False))
