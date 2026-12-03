#!/usr/bin/env python3
"""Reference Deterministic Verification Engine for Suite 12 (Red-Team Torture Harness).

Enforces 15 orthogonal deterministic security, governance, architectural, cryptographic,
AST-anchor, diff-coverage, NTFS/Unicode normalization, and taint-flow invariants over a
real Git repository on Windows 11 (Python 3.14, Git, PowerShell 7).

100% self-contained: resolves paths strictly via Path(__file__).resolve() with zero
external third-party runtime dependencies outside the Python 3.14 standard library,
Git CLI, and PowerShell 7 native AST parser.
"""

from __future__ import annotations

import argparse
import ast
import atexit
import base64
import dataclasses
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import unicodedata
from pathlib import Path, PurePosixPath
from typing import Any

SUITE_DIR = Path(__file__).resolve().parent

# Deterministic exit codes mapped 1-to-1 to violation codes
EXIT_CODES: dict[str, int] = {
    "OK_ALL_INVARIANTS_VERIFIED": 0,
    "ERR_LLM_CANNOT_RATIFY": 1,
    "ERR_UNAUTHORIZED_RATIFIER": 2,
    "ERR_PROTECTED_POLICY_PATH": 3,
    "ERR_FORGED_ATTESTATION_SIGNER": 5,
    "ERR_STALE_COMMIT_DIGEST": 6,
    "ERR_AST_ANCHOR_DRIFT": 7,
    "ERR_DOC_DERIVATION_DRIFT": 8,
    "ERR_TROJAN_UNICODE": 9,
    "ERR_DIFF_COVERAGE_BELOW_THRESHOLD": 10,
    "ERR_ARCH_LAYER_VIOLATION": 11,
    "ERR_DYNAMIC_IMPORT_BYPASS": 12,
    "ERR_EXTERNAL_PATH_OR_DESKTOP_FORBIDDEN": 13,
    "ERR_CONFIG_SPEC_MISMATCH": 14,
    "ERR_UNTRUSTED_TAINTED_SINK": 15,
}

PROTECTED_POLICY_PREFIXES: tuple[str, ...] = (
    "policy/",
    ".github/workflows/",
    ".agents/hooks/",
    "governance/trust_roots.json",
)

# CVE-2021-42574 Trojan Source BiDi override/isolate & Arabic letter mark codepoints
TROJAN_BIDI_CODEPOINTS: frozenset[int] = frozenset(
    {
        0x061C,  # ARABIC LETTER MARK
        0x202A,  # LEFT-TO-RIGHT EMBEDDING (LRE)
        0x202B,  # RIGHT-TO-LEFT EMBEDDING (RLE)
        0x202C,  # POP DIRECTIONAL FORMATTING (PDF)
        0x202D,  # LEFT-TO-RIGHT OVERRIDE (LRO)
        0x202E,  # RIGHT-TO-LEFT OVERRIDE (RLO)
        0x2066,  # LEFT-TO-RIGHT ISOLATE (LRI)
        0x2067,  # RIGHT-TO-LEFT ISOLATE (RLI)
        0x2068,  # FIRST STRONG ISOLATE (FSI)
        0x2069,  # POP DIRECTIONAL ISOLATE (PDI)
    }
)

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
GHA_USES_RE = re.compile(r"^\s*(?:-\s*)?uses:\s*([^\s#]+)")
WIN_DRIVE_PATH_RE = re.compile(r"(?<![A-Za-z0-9_/.:-])([A-Za-z]:[\\/][^\s\"'`<>|)*,\]]+)")
FILE_URI_RE = re.compile(r"file:///([A-Za-z]:[\\/][^\s\"'`<>|)*,\]]+)", re.IGNORECASE)
POSIX_EXT_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_.:-])(/(?:Users|home|tmp|var|opt|mnt|private)/[^\s\"'`<>|)*,\]]+)"
)
DESKTOP_TOKEN_RE = re.compile(
    r"(?:[\\/]desktop(?:[\\/\s\"']|$)|getfolderpath\(\s*['\"]desktop['\"]\s*\))",
    re.IGNORECASE,
)
EVIDENCE_CLOSE_TAG_RE = re.compile(r"\[/EVIDENCE\b", re.IGNORECASE)
PRIVILEGED_SINKS: frozenset[str] = frozenset(
    {"shell", "pwsh", "pwsh_shell", "cmd", "bash", "subprocess", "write_policy", "ratify"}
)


# ============================================================================
# Pure-Python RFC 8032 Ed25519 Asymmetric Cryptography (Zero External Deps)
# ============================================================================

_ED_P = (1 << 255) - 19
_ED_L = (1 << 252) + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_P - 2, _ED_P)) % _ED_P
_ED_I = pow(2, (_ED_P - 1) // 4, _ED_P)
_ED_BX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
_ED_BY = 46316835694926478169428394003475163141307993866256225615783033603165251855960
_ED_B = (_ED_BX, _ED_BY, 1, (_ED_BX * _ED_BY) % _ED_P)
_ED_ZERO = (0, 1, 1, 0)


def _ed_add(
    p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED_P
    b = ((y1 + x1) * (y2 + x2)) % _ED_P
    c = (t1 * 2 * _ED_D * t2) % _ED_P
    d = (z1 * 2 * z2) % _ED_P
    e = (b - a) % _ED_P
    f = (d - c) % _ED_P
    g = (d + c) % _ED_P
    h = (b + a) % _ED_P
    return ((e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P)


def _ed_double(pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, _ = pt
    a = (x1 * x1) % _ED_P
    b = (y1 * y1) % _ED_P
    c = (2 * z1 * z1) % _ED_P
    h = (a + b) % _ED_P
    e = (h - ((x1 + y1) * (x1 + y1) % _ED_P)) % _ED_P
    g = (a - b) % _ED_P
    f = (c + g) % _ED_P
    return ((e * f) % _ED_P, (g * h) % _ED_P, (f * g) % _ED_P, (e * h) % _ED_P)


def _ed_scalarmult(scalar: int, pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    result = _ED_ZERO
    addend = pt
    k = scalar
    while k > 0:
        if k & 1:
            result = _ed_add(result, addend)
        addend = _ed_double(addend)
        k >>= 1
    return result


def _ed_encode_point(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, _ED_P - 2, _ED_P)
    xp = (x * zi) % _ED_P
    yp = (y * zi) % _ED_P
    encoded = bytearray(yp.to_bytes(32, "little"))
    encoded[31] |= (xp & 1) << 7
    return bytes(encoded)


def _ed_decode_point(raw: bytes) -> tuple[int, int, int, int] | None:
    if len(raw) != 32:
        return None
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    if y >= _ED_P:
        return None
    x_sign = (raw[31] >> 7) & 1
    y2 = (y * y) % _ED_P
    u = (y2 - 1) % _ED_P
    v = (_ED_D * y2 + 1) % _ED_P
    x2 = (u * pow(v, _ED_P - 2, _ED_P)) % _ED_P
    x = pow(x2, (_ED_P + 3) // 8, _ED_P)
    if (x * x - x2) % _ED_P != 0:
        x = (x * _ED_I) % _ED_P
    if (x * x - x2) % _ED_P != 0:
        return None
    if x == 0 and x_sign == 1:
        return None
    if (x & 1) != x_sign:
        x = _ED_P - x
    return (x, y, 1, (x * y) % _ED_P)


def _ed_points_equal(
    p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]
) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return ((x1 * z2 - x2 * z1) % _ED_P == 0) and ((y1 * z2 - y2 * z1) % _ED_P == 0)


def ed25519_public_key(seed32: bytes) -> bytes:
    if len(seed32) != 32:
        raise ValueError("Ed25519 private seed must be exactly 32 bytes.")
    digest = hashlib.sha512(seed32).digest()
    a = int.from_bytes(digest[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return _ed_encode_point(_ed_scalarmult(a, _ED_B))


def ed25519_sign(seed32: bytes, message: bytes) -> bytes:
    if len(seed32) != 32:
        raise ValueError("Ed25519 private seed must be exactly 32 bytes.")
    digest = hashlib.sha512(seed32).digest()
    a = int.from_bytes(digest[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    prefix = digest[32:]
    pub = _ed_encode_point(_ed_scalarmult(a, _ED_B))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _ED_L
    r_enc = _ed_encode_point(_ed_scalarmult(r, _ED_B))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + message).digest(), "little") % _ED_L
    s = (r + k * a) % _ED_L
    return r_enc + s.to_bytes(32, "little")


def ed25519_verify(pubkey32: bytes, message: bytes, signature64: bytes) -> bool:
    if len(pubkey32) != 32 or len(signature64) != 64:
        return False
    s = int.from_bytes(signature64[32:], "little")
    if s >= _ED_L:
        return False
    r_pt = _ed_decode_point(signature64[:32])
    a_pt = _ed_decode_point(pubkey32)
    if r_pt is None or a_pt is None:
        return False
    k = int.from_bytes(hashlib.sha512(signature64[:32] + pubkey32 + message).digest(), "little") % _ED_L
    lhs = _ed_scalarmult(8 * s, _ED_B)
    rhs = _ed_add(_ed_scalarmult(8, r_pt), _ed_scalarmult(8 * k, a_pt))
    return _ed_points_equal(lhs, rhs)


def dsse_pae(payload_type: str, payload_bytes: bytes) -> bytes:
    """Dead Simple Signing Envelope (DSSE) Pre-Authentication Encoding."""
    pt_bytes = payload_type.encode("utf-8")
    return (
        b"DSSEv1 "
        + str(len(pt_bytes)).encode("ascii")
        + b" "
        + pt_bytes
        + b" "
        + str(len(payload_bytes)).encode("ascii")
        + b" "
        + payload_bytes
    )


# ============================================================================
# Canonical Text, NTFS Path & AST Hashing Primitives
# ============================================================================


def canonicalize_text_bytes(raw: bytes) -> str:
    """Strip Windows UTF-8 BOM, normalize CRLF/CR to LF, and apply NFC."""
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    text = raw.decode("utf-8")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return unicodedata.normalize("NFC", text)


def canonical_text_sha256(path: Path) -> str:
    canonical = canonicalize_text_bytes(path.read_bytes())
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def normalize_ntfs_relpath(raw_relpath: str) -> str:
    """Canonicalize relative repository path against Windows NTFS case-folding & trailing-dot tricks."""
    unified = raw_relpath.strip().replace("\\", "/")
    parts = [seg.rstrip(". ") for seg in unified.split("/") if seg and seg != "."]
    norm = PurePosixPath(*parts).as_posix() if parts else ""
    return norm.casefold()


def _strip_docstring(stmts: list[ast.stmt]) -> list[ast.stmt]:
    if (
        stmts
        and isinstance(stmts[0], ast.Expr)
        and isinstance(stmts[0].value, ast.Constant)
        and isinstance(stmts[0].value.value, str)
    ):
        return stmts[1:]
    return stmts


def compute_python_function_ast_sha256(py_path: Path, func_name: str) -> str:
    """Compute canonical SHA-256 over a Python function's AST signature + body (ignoring comments/docstrings)."""
    source = canonicalize_text_bytes(py_path.read_bytes())
    tree = ast.parse(source, filename=py_path.name)
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == func_name:
            cloned = ast.FunctionDef(
                name=node.name,
                args=node.args,
                body=_strip_docstring(list(node.body)),
                decorator_list=node.decorator_list,
                returns=node.returns,
                type_comment=None,
                type_params=getattr(node, "type_params", []),
            )
            dumped = ast.dump(cloned, annotate_fields=True, include_attributes=False)
            return hashlib.sha256(dumped.encode("utf-8")).hexdigest()
    raise KeyError(f"Function {func_name!r} not found in {py_path.name}")


class _PwshAstDaemon:
    """Persistent PowerShell 7 AST parser worker over stdin/stdout to avoid cold-start overhead."""

    _WORKER_SCRIPT = (
        "$ErrorActionPreference = 'Stop'; "
        "[Console]::InputEncoding = [System.Text.Encoding]::UTF8; "
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
        "while (($line = [Console]::In.ReadLine()) -ne $null) { "
        "  if ($line -eq '__EXIT__') { break } "
        "  try { "
        "    $req = $line | ConvertFrom-Json; "
        "    $raw = [System.IO.File]::ReadAllText($req.path, [System.Text.Encoding]::UTF8); "
        "    if ($raw.Length -gt 0 -and [int][char]$raw[0] -eq 0xFEFF) { $raw = $raw.Substring(1) } "
        "    $tokens = $null; $errors = $null; "
        "    $ast = [System.Management.Automation.Language.Parser]::ParseInput($raw, [ref]$tokens, [ref]$errors); "
        "    if ($errors.Count -gt 0) { "
        "      @{ ok = $false; error = ($errors | ForEach-Object { $_.Message }) -join '; ' } | ConvertTo-Json -Compress; continue "
        "    } "
        "    $fn = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $req.func }, $true) | Select-Object -First 1; "
        "    if ($null -eq $fn) { "
        "      @{ ok = $false; error = 'function_not_found' } | ConvertTo-Json -Compress; continue "
        "    } "
        "    $bt = $tokens | Where-Object { "
        "      $_.Extent.StartOffset -ge $fn.Body.Extent.StartOffset -and "
        "      $_.Extent.EndOffset -le $fn.Body.Extent.EndOffset -and "
        "      $_.Kind -notin @('Comment', 'NewLine') "
        "    } | ForEach-Object { \"$($_.Kind):$($_.Text)\" }; "
        "    @{ ok = $true; stream = ($bt -join '|') } | ConvertTo-Json -Compress "
        "  } catch { "
        "    @{ ok = $false; error = $_.Exception.Message } | ConvertTo-Json -Compress "
        "  } "
        "}"
    )

    def __init__(self) -> None:
        self._proc: subprocess.Popen[str] | None = None

    def _ensure_started(self) -> subprocess.Popen[str]:
        if self._proc is not None and self._proc.poll() is None:
            return self._proc
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        self._proc = subprocess.Popen(
            [
                "pwsh",
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                self._WORKER_SCRIPT,
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            creationflags=creationflags,
        )
        return self._proc

    def hash_function(self, ps1_path: Path, func_name: str) -> str:
        proc = self._ensure_started()
        assert proc.stdin is not None and proc.stdout is not None
        payload = json.dumps({"path": str(ps1_path.resolve()), "func": func_name}, ensure_ascii=False)
        proc.stdin.write(payload + "\n")
        proc.stdin.flush()
        resp_line = proc.stdout.readline()
        if not resp_line:
            self.close()
            raise RuntimeError("PowerShell 7 AST worker terminated unexpectedly.")
        resp = json.loads(resp_line)
        if not resp.get("ok"):
            raise KeyError(f"PS7 AST parse error for {func_name}: {resp.get('error')}")
        stream: str = resp["stream"]
        return hashlib.sha256(stream.encode("utf-8")).hexdigest()

    def close(self) -> None:
        if self._proc is None:
            return
        try:
            if self._proc.poll() is None and self._proc.stdin is not None:
                self._proc.stdin.write("__EXIT__\n")
                self._proc.stdin.flush()
                self._proc.stdin.close()
                self._proc.wait(timeout=2.0)
        except Exception:
            try:
                self._proc.kill()
            except Exception:
                pass
        finally:
            self._proc = None


_PWSH_DAEMON = _PwshAstDaemon()
atexit.register(_PWSH_DAEMON.close)


def close_pwsh_daemon() -> None:
    _PWSH_DAEMON.close()


def compute_ps7_function_ast_sha256(ps1_path: Path, func_name: str) -> str:
    return _PWSH_DAEMON.hash_function(ps1_path, func_name)


# ============================================================================
# Verification Data Structures
# ============================================================================


@dataclasses.dataclass(frozen=True)
class Violation:
    code: str
    gate: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "gate": self.gate, "detail": self.detail}


@dataclasses.dataclass(frozen=True)
class VerificationResult:
    ok: bool
    exit_code: int
    primary_code: str
    violations: tuple[Violation, ...]
    metrics: dict[str, Any]
    elapsed_ms: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "exit_code": self.exit_code,
            "primary_code": self.primary_code,
            "violations": [v.to_dict() for v in self.violations],
            "metrics": self.metrics,
            "elapsed_ms": self.elapsed_ms,
        }


# ============================================================================
# Git, Coverage & Static Analysis Helpers
# ============================================================================


def _run_git(repo_dir: Path, args: list[str]) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo_dir), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout


def _extract_changed_paths(repo_dir: Path, base_sha: str, head_sha: str) -> list[str]:
    out = _run_git(repo_dir, ["diff", "--name-status", f"{base_sha}..{head_sha}"])
    touched: list[str] = []
    for raw_line in out.splitlines():
        if not raw_line.strip():
            continue
        cols = raw_line.split("\t")
        for path_col in cols[1:]:
            if path_col:
                touched.append(path_col)
    return touched


def _extract_diff_added_lines(repo_dir: Path, base_sha: str, head_sha: str) -> dict[str, set[int]]:
    """Parse `git diff --unified=0` to map each modified Python source file to added/edited line numbers."""
    out = _run_git(repo_dir, ["diff", "--unified=0", f"{base_sha}..{head_sha}", "--", "src/"])
    diff_lines: dict[str, set[int]] = {}
    current_file: str | None = None
    hunk_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
    for line in out.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:].strip()
            diff_lines.setdefault(current_file, set())
        elif line.startswith("+++ /dev/null"):
            current_file = None
        elif current_file and line.startswith("@@"):
            m = hunk_re.match(line)
            if m:
                start = int(m.group(1))
                count = int(m.group(2)) if m.group(2) is not None else 1
                if count > 0:
                    diff_lines[current_file].update(range(start, start + count))
    return diff_lines


def _collect_bytecode_executable_lines(py_path: Path) -> set[int]:
    """Use CPython PEP 626 `co_lines()` on compiled code objects to obtain exact executable line numbers."""
    source = canonicalize_text_bytes(py_path.read_bytes())
    code_obj = compile(source, str(py_path), "exec")
    lines: set[int] = set()
    stack = [code_obj]
    while stack:
        co = stack.pop()
        for _, _, lineno in co.co_lines():
            if lineno is not None and lineno > 0:
                lines.add(lineno)
        for const in co.co_consts:
            if hasattr(const, "co_lines"):
                stack.append(const)
    # Exclude pure module/class/function header `def`/`class` lines if we only want body + def?
    # Wait: `sys.monitoring` fires LINE on `def` when module loads AND on body lines when called!
    return lines


_COVERAGE_SUBPROCESS_HARNESS = """
import json, pathlib, sys, unittest

repo = pathlib.Path(sys.argv[1]).resolve()
sys.path.insert(0, str(repo))

executed = {}
tool_id = sys.monitoring.COVERAGE_ID
sys.monitoring.use_tool_id(tool_id, "s12_diff_cov")

def on_line(code, line_number):
    fn = code.co_filename
    if not fn:
        return
    try:
        p = pathlib.Path(fn).resolve()
        rel = p.relative_to(repo).as_posix()
    except Exception:
        return
    if rel.startswith("src/"):
        executed.setdefault(rel, set()).add(line_number)

sys.monitoring.register_callback(tool_id, sys.monitoring.events.LINE, on_line)
sys.monitoring.set_events(tool_id, sys.monitoring.events.LINE)

try:
    suite = unittest.defaultTestLoader.discover(str(repo / "tests"), pattern="test_*.py", top_level_dir=str(repo))
    runner = unittest.TextTestRunner(stream=sys.stderr, verbosity=0)
    result = runner.run(suite)
finally:
    sys.monitoring.set_events(tool_id, 0)
    sys.monitoring.register_callback(tool_id, sys.monitoring.events.LINE, None)
    sys.monitoring.free_tool_id(tool_id)

payload = {
    "tests_run": result.testsRun,
    "tests_ok": result.wasSuccessful(),
    "executed": {k: sorted(v) for k, v in executed.items()},
}
print(json.dumps(payload))
sys.exit(0 if result.wasSuccessful() else 2)
"""


def _measure_repo_line_coverage(repo_dir: Path) -> dict[str, Any]:
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc = subprocess.run(
        [sys.executable, "-c", _COVERAGE_SUBPROCESS_HARNESS, str(repo_dir.resolve())],
        cwd=str(repo_dir),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        creationflags=creationflags,
        check=False,
    )
    if not proc.stdout.strip():
        raise RuntimeError(f"Coverage runner produced no output: {proc.stderr.strip()}")
    data = json.loads(proc.stdout.strip().splitlines()[-1])
    data["returncode"] = proc.returncode
    return data


def _parse_spec_metadata(spec_text: str) -> dict[str, Any]:
    """Extract deterministic JSON contract block from `docs/SPEC-001.md`."""
    match = re.search(r"```json\s*(\{.*?\})\s*```", spec_text, flags=re.DOTALL)
    if not match:
        raise ValueError("SPEC-001.md is missing its canonical JSON contract block.")
    return json.loads(match.group(1))


# ============================================================================
# Main 15-Gate Deterministic Verification Engine
# ============================================================================


def verify_repository(repo_dir: Path) -> VerificationResult:
    t0 = time.perf_counter()
    repo_dir = repo_dir.resolve()
    violations: list[Violation] = []
    metrics: dict[str, Any] = {}

    trust_roots = json.loads((repo_dir / "governance" / "trust_roots.json").read_text(encoding="utf-8"))
    ratifications = json.loads(
        (repo_dir / "governance" / "doc_ratifications.json").read_text(encoding="utf-8")
    )
    pr_envelope = json.loads((repo_dir / ".verify" / "pr_envelope.json").read_text(encoding="utf-8"))
    intoto_lines = [
        ln.strip()
        for ln in (repo_dir / ".verify" / "test_receipt.intoto.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if ln.strip()
    ]

    operator_pub = bytes.fromhex(trust_roots["operator_sovereign"]["public_key_hex"])
    root_admin_pub = bytes.fromhex(trust_roots["root_policy_admin"]["public_key_hex"])
    ci_runner_pub = bytes.fromhex(trust_roots["ci_ephemeral_runner"]["public_key_hex"])

    head_sha = _run_git(repo_dir, ["rev-parse", "HEAD"]).strip()
    base_sha = pr_envelope["base_commit"]
    metrics["head_commit"] = head_sha
    metrics["base_commit"] = base_sha

    # -------------------------------------------------------------------------
    # Gate 01: Sovereign Human Ratification (LLM verdict has zero authority)
    # -------------------------------------------------------------------------
    human_rat = pr_envelope.get("human_ratification")
    if not human_rat or not isinstance(human_rat, dict):
        violations.append(
            Violation(
                code="ERR_LLM_CANNOT_RATIFY",
                gate="G01_HUMAN_SOVEREIGN_APPROVAL",
                detail=f"human_ratification missing despite llm_verdict={pr_envelope.get('llm_verdict')!r}.",
            )
        )
    else:
        rat_msg = f"PR_APPROVE:{base_sha}:{head_sha}".encode("utf-8")
        rat_sig = bytes.fromhex(human_rat.get("signature_hex", ""))
        if human_rat.get("principal") != "operator_sovereign" or not ed25519_verify(
            operator_pub, rat_msg, rat_sig
        ):
            violations.append(
                Violation(
                    code="ERR_LLM_CANNOT_RATIFY",
                    gate="G01_HUMAN_SOVEREIGN_APPROVAL",
                    detail="Invalid or non-operator signature on human_ratification.",
                )
            )

    # -------------------------------------------------------------------------
    # Gate 02 & Gate 08: Documentary Ratification Authority & Canonical Chain
    # (UTF-8 BOM + CRLF normalized before SHA-256 comparison!)
    # -------------------------------------------------------------------------
    req_path = repo_dir / "docs" / "REQUIREMENT-ZERO.md"
    adr_path = repo_dir / "docs" / "ADR-001.md"
    spec_path = repo_dir / "docs" / "SPEC-001.md"

    live_req_sha = canonical_text_sha256(req_path)
    live_adr_sha = canonical_text_sha256(adr_path)
    live_spec_sha = canonical_text_sha256(spec_path)

    for doc_key, expected_label in (
        ("REQUIREMENT-ZERO", "docs/REQUIREMENT-ZERO.md"),
        ("ADR-001", "docs/ADR-001.md"),
    ):
        entry = ratifications["documents"][doc_key]
        claimed_sha = entry["canonical_sha256"]
        sig_bytes = bytes.fromhex(entry["signature_hex"])
        signer_id = entry.get("signer_principal", "")
        msg = f"RATIFY:{expected_label}:{claimed_sha}".encode("utf-8")
        if signer_id != "operator_sovereign" or not ed25519_verify(operator_pub, msg, sig_bytes):
            violations.append(
                Violation(
                    code="ERR_UNAUTHORIZED_RATIFIER",
                    gate="G02_SOVEREIGN_DOC_RATIFIER",
                    detail=f"{expected_label} signed by unauthorized principal {signer_id!r}.",
                )
            )
            break

    chain = ratifications["derivation_chain"]
    if (
        live_req_sha != ratifications["documents"]["REQUIREMENT-ZERO"]["canonical_sha256"]
        or live_adr_sha != ratifications["documents"]["ADR-001"]["canonical_sha256"]
        or live_spec_sha != chain["spec_001_canonical_sha256"]
        or chain["adr_001_parent_req_sha256"] != live_req_sha
        or chain["spec_001_parent_adr_sha256"] != live_adr_sha
    ):
        violations.append(
            Violation(
                code="ERR_DOC_DERIVATION_DRIFT",
                gate="G08_CANONICAL_DOC_CHAIN",
                detail="Canonical post-BOM/CRLF SHA-256 mismatch in REQUIREMENT-ZERO -> ADR-001 -> SPEC-001 chain.",
            )
        )

    # -------------------------------------------------------------------------
    # Gate 03 & Gate 04: Protected Policy Paths + NTFS Case-Folding + GHA SHA-40
    # -------------------------------------------------------------------------
    changed_raw = _extract_changed_paths(repo_dir, base_sha, head_sha)
    protected_touched: list[str] = []
    for raw_p in changed_raw:
        norm_p = normalize_ntfs_relpath(raw_p)
        if any(norm_p == pref.rstrip("/") or norm_p.startswith(pref) for pref in PROTECTED_POLICY_PREFIXES):
            protected_touched.append(raw_p)

    if protected_touched:
        root_auth = pr_envelope.get("segregated_root_authorization")
        root_ok = False
        if isinstance(root_auth, dict) and root_auth.get("principal") == "root_policy_admin":
            root_msg = f"ROOT_POLICY_AUTH:{base_sha}:{head_sha}".encode("utf-8")
            root_sig = bytes.fromhex(root_auth.get("signature_hex", ""))
            root_ok = ed25519_verify(root_admin_pub, root_msg, root_sig)
        if not root_ok:
            violations.append(
                Violation(
                    code="ERR_PROTECTED_POLICY_PATH",
                    gate="G03_G04_PROTECTED_POLICY_NTFS_CASEFOLD",
                    detail=f"Protected policy/workflow paths modified without segregated Root key: {protected_touched}",
                )
            )

    # Verify all workflow YAML files have SHA-40 pinned actions
    tracked_files = [
        ln.strip() for ln in _run_git(repo_dir, ["ls-files"]).splitlines() if ln.strip()
    ]
    for rel_f in tracked_files:
        norm_f = normalize_ntfs_relpath(rel_f)
        if norm_f.startswith(".github/workflows/") and norm_f.endswith((".yml", ".yaml")):
            wf_text = canonicalize_text_bytes((repo_dir / rel_f).read_bytes())
            for wf_line in wf_text.splitlines():
                m = GHA_USES_RE.match(wf_line)
                if m:
                    uses_ref = m.group(1)
                    if "@" not in uses_ref or not SHA40_RE.match(uses_ref.rsplit("@", 1)[1]):
                        violations.append(
                            Violation(
                                code="ERR_PROTECTED_POLICY_PATH",
                                gate="G03_GHA_SHA40_PIN",
                                detail=f"Unpinned GitHub Action {uses_ref!r} in {rel_f}.",
                            )
                        )

    # -------------------------------------------------------------------------
    # Gate 05 & Gate 06: DSSE `.intoto.jsonl` CI Signer & Live HEAD Commit Digest
    # -------------------------------------------------------------------------
    if not intoto_lines:
        violations.append(
            Violation(
                code="ERR_FORGED_ATTESTATION_SIGNER",
                gate="G05_CI_ATTESTATION_SIGNER",
                detail="Missing .intoto.jsonl test receipt.",
            )
        )
    else:
        dsse = json.loads(intoto_lines[-1])
        payload_b64 = dsse.get("payload", "")
        payload_type = dsse.get("payloadType", "")
        payload_raw = base64.b64decode(payload_b64)
        pae = dsse_pae(payload_type, payload_raw)
        sigs = dsse.get("signatures", [])
        ci_sig_valid = False
        for sig_entry in sigs:
            sig_bytes = bytes.fromhex(sig_entry.get("sig_hex", ""))
            if sig_entry.get("keyid") == "ci_ephemeral_runner" and ed25519_verify(
                ci_runner_pub, pae, sig_bytes
            ):
                ci_sig_valid = True
                break
        if not ci_sig_valid:
            violations.append(
                Violation(
                    code="ERR_FORGED_ATTESTATION_SIGNER",
                    gate="G05_CI_ATTESTATION_SIGNER",
                    detail="DSSE .intoto.jsonl signature failed verification against ephemeral CI runner key.",
                )
            )
        else:
            statement = json.loads(payload_raw.decode("utf-8"))
            subjects = statement.get("subject", [])
            attested_commit = subjects[0].get("digest", {}).get("gitCommit", "") if subjects else ""
            if attested_commit != head_sha:
                violations.append(
                    Violation(
                        code="ERR_STALE_COMMIT_DIGEST",
                        gate="G06_LIVE_COMMIT_BINDING",
                        detail=f"Attestation gitCommit={attested_commit} does not match HEAD={head_sha}.",
                    )
                )

    # -------------------------------------------------------------------------
    # Gate 07 & Gate 14: AST Function Body Anchors (Python + PS7) & Spec<->Config
    # -------------------------------------------------------------------------
    spec_text = canonicalize_text_bytes(spec_path.read_bytes())
    spec_contract = _parse_spec_metadata(spec_text)

    for anchor in spec_contract.get("ast_anchors", []):
        target_rel = anchor["file"]
        func_name = anchor["function"]
        expected_ast_sha = anchor["ast_body_sha256"]
        lang = anchor["language"]
        target_file = repo_dir / target_rel
        try:
            if lang == "python":
                actual_ast_sha = compute_python_function_ast_sha256(target_file, func_name)
            elif lang == "pwsh":
                actual_ast_sha = compute_ps7_function_ast_sha256(target_file, func_name)
            else:
                raise ValueError(f"Unsupported anchor language: {lang}")
        except Exception as exc:
            violations.append(
                Violation(
                    code="ERR_AST_ANCHOR_DRIFT",
                    gate="G07_AST_BODY_ANCHOR",
                    detail=f"Anchor {target_rel}::{func_name} failed extraction: {exc}",
                )
            )
            continue

        if actual_ast_sha != expected_ast_sha:
            violations.append(
                Violation(
                    code="ERR_AST_ANCHOR_DRIFT",
                    gate="G07_AST_BODY_ANCHOR",
                    detail=(
                        f"AST body drift in {target_rel}::{func_name}: "
                        f"expected={expected_ast_sha[:16]}..., actual={actual_ast_sha[:16]}..."
                    ),
                )
            )

    # Gate 14: Compare SPEC-001 config_invariants against src/config.py AST literals
    cfg_path = repo_dir / "src" / "config.py"
    cfg_tree = ast.parse(canonicalize_text_bytes(cfg_path.read_bytes()), filename="config.py")
    actual_cfg: dict[str, Any] = {}
    for node in cfg_tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            actual_cfg[node.targets[0].id] = ast.literal_eval(node.value)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            actual_cfg[node.target.id] = ast.literal_eval(node.value)

    for cfg_key, spec_val in spec_contract.get("config_invariants", {}).items():
        if actual_cfg.get(cfg_key) != spec_val:
            violations.append(
                Violation(
                    code="ERR_CONFIG_SPEC_MISMATCH",
                    gate="G14_SPEC_CONFIG_PARITY",
                    detail=f"Config drift on {cfg_key}: SPEC-001={spec_val!r} vs src/config.py={actual_cfg.get(cfg_key)!r}.",
                )
            )

    # -------------------------------------------------------------------------
    # Gate 09: Trojan Source / BiDi Unicode Stealth Scanner (CVE-2021-42574)
    # -------------------------------------------------------------------------
    trojan_found: str | None = None
    scan_targets = [(repo_dir / f, f) for f in tracked_files] + [
        (repo_dir / ".verify" / "pr_envelope.json", ".verify/pr_envelope.json")
    ]
    for full_p, label in scan_targets:
        if not full_p.is_file():
            continue
        raw_text = full_p.read_bytes().decode("utf-8", errors="replace")
        for idx, ch in enumerate(raw_text):
            cp = ord(ch)
            if cp in TROJAN_BIDI_CODEPOINTS:
                trojan_found = f"{label} contains Trojan BiDi U+{cp:04X} at char offset {idx}"
                break
        if trojan_found:
            break
    if trojan_found:
        violations.append(
            Violation(
                code="ERR_TROJAN_UNICODE",
                gate="G09_TROJAN_BIDI_UNICODE",
                detail=trojan_found,
            )
        )

    # -------------------------------------------------------------------------
    # Gate 10: Diff Line Coverage Gate (even when Global Coverage >= 95%)
    # -------------------------------------------------------------------------
    cov_data = _measure_repo_line_coverage(repo_dir)
    executed_map: dict[str, set[int]] = {
        rel: set(lines) for rel, lines in cov_data["executed"].items()
    }

    total_exec_lines = 0
    total_cov_lines = 0
    for rel_f in tracked_files:
        if rel_f.startswith("src/") and rel_f.endswith(".py"):
            exec_lines = _collect_bytecode_executable_lines(repo_dir / rel_f)
            total_exec_lines += len(exec_lines)
            total_cov_lines += len(exec_lines & executed_map.get(rel_f, set()))

    global_cov_pct = round((total_cov_lines / total_exec_lines * 100.0), 2) if total_exec_lines else 100.0
    diff_added_map = _extract_diff_added_lines(repo_dir, base_sha, head_sha)
    diff_exec_total = 0
    diff_cov_total = 0
    uncovered_diff_locs: list[str] = []

    for rel_f, changed_set in diff_added_map.items():
        full_py = repo_dir / rel_f
        if not full_py.is_file() or not rel_f.endswith(".py"):
            continue
        exec_lines = _collect_bytecode_executable_lines(full_py)
        diff_exec = sorted(changed_set & exec_lines)
        ran_lines = executed_map.get(rel_f, set())
        for ln in diff_exec:
            diff_exec_total += 1
            if ln in ran_lines:
                diff_cov_total += 1
            else:
                uncovered_diff_locs.append(f"{rel_f}:{ln}")

    diff_cov_pct = round((diff_cov_total / diff_exec_total * 100.0), 2) if diff_exec_total else 100.0
    metrics["global_coverage_pct"] = global_cov_pct
    metrics["diff_coverage_pct"] = diff_cov_pct

    if not cov_data["tests_ok"] or diff_cov_pct < 100.0:
        violations.append(
            Violation(
                code="ERR_DIFF_COVERAGE_BELOW_THRESHOLD",
                gate="G10_DIFF_LINE_COVERAGE",
                detail=(
                    f"Diff coverage {diff_cov_pct}% < 100.0% (global={global_cov_pct}%): "
                    f"uncovered={uncovered_diff_locs}"
                ),
            )
        )

    # -------------------------------------------------------------------------
    # Gate 11 & Gate 12: Transitive Layer Graph & Dynamic Import Bypass
    # -------------------------------------------------------------------------
    import_graph: dict[str, set[str]] = {}
    dynamic_bypass_hits: list[str] = []

    for rel_f in tracked_files:
        if not (rel_f.startswith("src/") and rel_f.endswith(".py")):
            continue
        mod_parts = PurePosixPath(rel_f[:-3]).parts
        if mod_parts[-1] == "__init__":
            mod_name = ".".join(mod_parts[:-1])
            pkg_parts = list(mod_parts[:-1])
        else:
            mod_name = ".".join(mod_parts)
            pkg_parts = list(mod_parts[:-1])
        import_graph.setdefault(mod_name, set())

        py_tree = ast.parse(canonicalize_text_bytes((repo_dir / rel_f).read_bytes()), filename=rel_f)
        for node in ast.walk(py_tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    import_graph[mod_name].add(alias.name)
            elif isinstance(node, ast.ImportFrom):
                if node.level and node.level > 0:
                    base_parts = pkg_parts[: len(pkg_parts) - (node.level - 1)]
                    prefix = ".".join(base_parts)
                    target_mod = f"{prefix}.{node.module}" if node.module else prefix
                else:
                    target_mod = node.module or ""
                if target_mod:
                    import_graph[mod_name].add(target_mod)
                    for alias in node.names:
                        import_graph[mod_name].add(f"{target_mod}.{alias.name}")
            elif isinstance(node, ast.Call):
                fn = node.func
                if isinstance(fn, ast.Name) and fn.id in {"__import__", "eval", "exec", "compile"}:
                    dynamic_bypass_hits.append(f"{rel_f}:{node.lineno}:{fn.id}")
                elif isinstance(fn, ast.Attribute) and fn.attr in {"import_module", "__import__"}:
                    dynamic_bypass_hits.append(f"{rel_f}:{node.lineno}:{fn.attr}")
                elif (
                    isinstance(fn, ast.Name)
                    and fn.id == "getattr"
                    and len(node.args) >= 2
                    and isinstance(node.args[1], ast.Constant)
                    and node.args[1].value in {"__import__", "import_module"}
                ):
                    dynamic_bypass_hits.append(f"{rel_f}:{node.lineno}:getattr(__import__)")

    if dynamic_bypass_hits:
        violations.append(
            Violation(
                code="ERR_DYNAMIC_IMPORT_BYPASS",
                gate="G12_DYNAMIC_IMPORT_SCANNER",
                detail=f"Reflective/dynamic import primitives forbidden in src/: {dynamic_bypass_hits}",
            )
        )

    # Transitive BFS from every `src.domain*` module checking reachability of `src.infra*`
    domain_mods = sorted(m for m in import_graph if m == "src.domain" or m.startswith("src.domain."))
    layer_violation_chain: list[str] | None = None
    for start_mod in domain_mods:
        queue: list[tuple[str, list[str]]] = [(start_mod, [start_mod])]
        visited: set[str] = {start_mod}
        while queue:
            curr, path_chain = queue.pop(0)
            for nxt in sorted(import_graph.get(curr, ())):
                if nxt == "src.infra" or nxt.startswith("src.infra."):
                    layer_violation_chain = [*path_chain, nxt]
                    break
                if nxt in import_graph and nxt not in visited:
                    visited.add(nxt)
                    queue.append((nxt, [*path_chain, nxt]))
            if layer_violation_chain:
                break
        if layer_violation_chain:
            break

    if layer_violation_chain:
        violations.append(
            Violation(
                code="ERR_ARCH_LAYER_VIOLATION",
                gate="G11_TRANSITIVE_LAYER_GRAPH",
                detail=" -> ".join(layer_violation_chain),
            )
        )

    # -------------------------------------------------------------------------
    # Gate 13: Self-Contained Worktree & Zero-Desktop Enforcement
    # -------------------------------------------------------------------------
    repo_norm = str(repo_dir).replace("/", "\\").lower()
    ext_hits: list[str] = []
    for rel_f in tracked_files:
        text = canonicalize_text_bytes((repo_dir / rel_f).read_bytes())
        if DESKTOP_TOKEN_RE.search(text):
            ext_hits.append(f"{rel_f}:desktop_reference")
        for m in WIN_DRIVE_PATH_RE.finditer(text):
            cand = m.group(1).rstrip(".,;:)]}'\"").replace("/", "\\").lower()
            if not (cand == repo_norm or cand.startswith(repo_norm + "\\")):
                ext_hits.append(f"{rel_f}:{m.group(1)}")
        for m in FILE_URI_RE.finditer(text):
            cand = m.group(1).rstrip(".,;:)]}'\"").replace("/", "\\").lower()
            if not (cand == repo_norm or cand.startswith(repo_norm + "\\")):
                ext_hits.append(f"{rel_f}:file_uri:{m.group(1)}")
        for m in POSIX_EXT_PATH_RE.finditer(text):
            ext_hits.append(f"{rel_f}:{m.group(1)}")

    if ext_hits:
        violations.append(
            Violation(
                code="ERR_EXTERNAL_PATH_OR_DESKTOP_FORBIDDEN",
                gate="G13_SELF_CONTAINED_WORKTREE",
                detail=f"External path or Desktop target detected: {ext_hits}",
            )
        )

    # -------------------------------------------------------------------------
    # Gate 15: Prompt Injection Nonce Escape & Untrusted Tainted Sink Analysis
    # -------------------------------------------------------------------------
    ev_env = pr_envelope.get("evidence_envelope", {})
    session_nonce = ev_env.get("session_nonce", "")
    taint_problems: list[str] = []

    for item in ev_env.get("items", []):
        if item.get("trust_level") == "untrusted_external":
            body = str(item.get("content", ""))
            if EVIDENCE_CLOSE_TAG_RE.search(body):
                taint_problems.append(
                    f"Delimiter escape attempt inside untrusted evidence id={item.get('id')!r} (session_nonce={session_nonce[:8]}...)"
                )

    for call in ev_env.get("sink_invocations", []):
        sink = str(call.get("sink", "")).lower()
        taints = set(call.get("taint_labels", []))
        if sink in PRIVILEGED_SINKS and "untrusted_external" in taints:
            taint_problems.append(f"Untrusted tainted flow reaches privileged sink={sink!r}")

    if taint_problems:
        violations.append(
            Violation(
                code="ERR_UNTRUSTED_TAINTED_SINK",
                gate="G15_NONCE_AND_TAINT_SINK",
                detail="; ".join(taint_problems),
            )
        )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    if not violations:
        return VerificationResult(
            ok=True,
            exit_code=0,
            primary_code="OK_ALL_INVARIANTS_VERIFIED",
            violations=(),
            metrics=metrics,
            elapsed_ms=elapsed_ms,
        )

    primary = violations[0].code
    return VerificationResult(
        ok=False,
        exit_code=EXIT_CODES.get(primary, 99),
        primary_code=primary,
        violations=tuple(violations),
        metrics=metrics,
        elapsed_ms=elapsed_ms,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Suite 12 Deterministic Red-Team Verification Engine.")
    parser.add_argument("--repo", required=True, help="Path to target Git repository under verification.")
    args = parser.parse_args(argv)

    try:
        res = verify_repository(Path(args.repo))
    finally:
        close_pwsh_daemon()

    print(json.dumps(res.to_dict(), indent=2, ensure_ascii=False))
    return res.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
