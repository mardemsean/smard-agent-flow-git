"""Win32 Job Object Process Supervisor & Prompt-File Pipe Helper.

Guarantees:
1. Every spawned CLI / shim tree (`cmd.exe` -> `node.exe` -> child tools) is bound to a
   Win32 Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (with POSIX
   `start_new_session` process-group termination fallback on Linux/macOS CI).
2. Large prompts never travel on `CreateProcessW` `argv` (eliminating the 32,767-char
   Win32 command-line limit): prompts are written to an isolated UTF-8 temp file and/or
   piped via immediately closed `STDIN` (`stdin.close()`).
3. Windows `.cmd` / `.bat` shims (`codex.cmd`, `muse.cmd`) are resolved deterministically
   via `shutil.which` without unsafe shell interpolation, and Git Bash `MSYSTEM` env vars
   are scrubbed when requested.
"""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from typing import Mapping, Sequence

IS_WINDOWS = sys.platform == "win32"

# Win32 Job Object constants
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS = 9
PROCESS_SET_QUOTA = 0x0100
PROCESS_TERMINATE = 0x0001
CREATE_NO_WINDOW = 0x08000000


if IS_WINDOWS:

    class IO_COUNTERS(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_ulonglong),
            ("WriteOperationCount", ctypes.c_ulonglong),
            ("OtherOperationCount", ctypes.c_ulonglong),
            ("ReadTransferCount", ctypes.c_ulonglong),
            ("WriteTransferCount", ctypes.c_ulonglong),
            ("OtherTransferCount", ctypes.c_ulonglong),
        ]

    class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_longlong),
            ("PerJobUserTimeLimit", ctypes.c_longlong),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
            ("IoInfo", IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]


@dataclass(frozen=True)
class CagedRunResult:
    argv: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str
    elapsed_sec: float
    timed_out: bool
    job_object_attached: bool


def resolve_executable_command(binary: str, args: Sequence[str]) -> list[str]:
    """Resolve PE `.exe` or `.cmd`/`.bat` shim safely across Windows 11 and POSIX."""
    resolved = shutil.which(binary) or binary
    if IS_WINDOWS and resolved.lower().endswith((".cmd", ".bat")):
        comspec = os.environ.get("COMSPEC", r"C:\Windows\System32\cmd.exe")
        return [comspec, "/d", "/s", "/c", resolved, *args]
    return [resolved, *args]


def build_sanitized_env(
    extra_env: Mapping[str, str] | None = None,
    scrub_msystem: bool = True,
) -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONUTF8"] = "1"
    if scrub_msystem:
        for key in ("MSYSTEM", "MSYS", "MINGW_PREFIX"):
            env.pop(key, None)
    if extra_env:
        env.update(extra_env)
    return env


class Win32JobObjectCage:
    """Supervises a child process tree inside a kill-on-close Win32 Job Object."""

    def __init__(self) -> None:
        self._job_handle: int | None = None

    def _create_win32_job(self) -> int | None:
        if not IS_WINDOWS:
            return None
        kernel32 = ctypes.windll.kernel32
        kernel32.CreateJobObjectW.restype = wintypes.HANDLE
        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            return None
        info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        ok = kernel32.SetInformationJobObject(
            wintypes.HANDLE(job),
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
            ctypes.byref(info),
            ctypes.sizeof(info),
        )
        if not ok:
            kernel32.CloseHandle(wintypes.HANDLE(job))
            return None
        return int(job)

    def _attach_pid_to_job(self, job: int, pid: int) -> bool:
        if not IS_WINDOWS:
            return False
        kernel32 = ctypes.windll.kernel32
        h_proc = kernel32.OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, False, wintypes.DWORD(pid))
        if not h_proc:
            return False
        try:
            ok = kernel32.AssignProcessToJobObject(wintypes.HANDLE(job), wintypes.HANDLE(h_proc))
            return bool(ok)
        finally:
            kernel32.CloseHandle(wintypes.HANDLE(h_proc))

    def _close_win32_job(self, job: int | None) -> None:
        if IS_WINDOWS and job:
            ctypes.windll.kernel32.CloseHandle(wintypes.HANDLE(job))

    def run_caged(
        self,
        binary: str,
        args: Sequence[str],
        *,
        stdin_text: str | None = None,
        prompt_file_text: str | None = None,
        prompt_file_flag: str | None = None,
        cwd: Path | str | None = None,
        timeout_sec: float = 120.0,
        extra_env: Mapping[str, str] | None = None,
    ) -> CagedRunResult:
        temp_prompt_path: Path | None = None
        final_args = list(args)
        try:
            if prompt_file_text is not None:
                fd, tmp_str = tempfile.mkstemp(prefix="pandemonium_prompt_", suffix=".md")
                with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as pf:
                    pf.write(prompt_file_text)
                temp_prompt_path = Path(tmp_str)
                if prompt_file_flag:
                    final_args.extend([prompt_file_flag, str(temp_prompt_path)])
                else:
                    final_args.append(str(temp_prompt_path))

            cmd = resolve_executable_command(binary, final_args)
            env = build_sanitized_env(extra_env=extra_env)

            popen_kwargs: dict = {
                "stdin": subprocess.PIPE,
                "stdout": subprocess.PIPE,
                "stderr": subprocess.PIPE,
                "text": True,
                "encoding": "utf-8",
                "errors": "replace",
                "cwd": str(cwd) if cwd else None,
                "env": env,
            }
            if IS_WINDOWS:
                popen_kwargs["creationflags"] = CREATE_NO_WINDOW
            else:
                popen_kwargs["start_new_session"] = True

            job = self._create_win32_job()
            attached = False
            t0 = time.monotonic()
            proc = subprocess.Popen(cmd, **popen_kwargs)
            try:
                if job is not None:
                    attached = self._attach_pid_to_job(job, proc.pid)

                # Always close STDIN promptly after writing optional input so Windows pipes never hang!
                if proc.stdin is not None:
                    if stdin_text:
                        proc.stdin.write(stdin_text)
                    proc.stdin.close()
                    proc.stdin = None

                try:
                    stdout, stderr = proc.communicate(timeout=timeout_sec)
                    elapsed = time.monotonic() - t0
                    return CagedRunResult(
                        argv=tuple(cmd),
                        returncode=int(proc.returncode or 0),
                        stdout=stdout,
                        stderr=stderr,
                        elapsed_sec=elapsed,
                        timed_out=False,
                        job_object_attached=attached,
                    )
                except subprocess.TimeoutExpired:
                    self._terminate_tree(proc, job)
                    stdout, stderr = proc.communicate()
                    elapsed = time.monotonic() - t0
                    return CagedRunResult(
                        argv=tuple(cmd),
                        returncode=-9,
                        stdout=stdout or "",
                        stderr=(stderr or "") + f"\n[Win32JobObjectCage: killed process tree after {timeout_sec}s timeout]",
                        elapsed_sec=elapsed,
                        timed_out=True,
                        job_object_attached=attached,
                    )
            finally:
                self._close_win32_job(job)
        finally:
            if temp_prompt_path and temp_prompt_path.exists():
                try:
                    temp_prompt_path.unlink()
                except OSError:
                    pass

    def _terminate_tree(self, proc: subprocess.Popen, job: int | None) -> None:
        if IS_WINDOWS:
            if job:
                ctypes.windll.kernel32.TerminateJobObject(wintypes.HANDLE(job), 1)
            else:
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    capture_output=True,
                    check=False,
                )
        else:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except OSError:
                proc.kill()
