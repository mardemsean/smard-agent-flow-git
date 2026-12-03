"""Suite 01 empirical traceability benchmark: Guardantix/doc-lattice + bearcove/tracey.

Self-contained reproducible test battery for Windows 11 (NTFS, CRLF, UTF-8 BOM).
Run via pytest:
    .bench-tools/s01/venv/Scripts/pytest.exe suites/s01_doc_traceability/test_suite.py -v
Or directly via Python:
    .bench-tools/s01/venv/Scripts/python.exe suites/s01_doc_traceability/test_suite.py
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterator

import pytest

SUITE_DIR = Path(__file__).resolve().parent
BENCH_DIR = SUITE_DIR.parent.parent
TOOLS_DIR = BENCH_DIR / ".bench-tools" / "s01"
DOC_LATTICE_EXE = TOOLS_DIR / "venv" / "Scripts" / "doc-lattice.exe"
TRACEY_EXE = TOOLS_DIR / "bin" / "tracey.exe"
BASELINE_DIR = SUITE_DIR / "fixtures" / "baseline"
TELEMETRY_OUT = BENCH_DIR / ".tmp_runs" / "s01_pytest_telemetry.json"

UTF8_BOM = b"\xef\xbb\xbf"


@dataclass(frozen=True)
class CommandMeasurement:
    case_id: str
    tool: str
    args: list[str]
    exit_code: int
    elapsed_ms: float
    stdout: str
    stderr: str


MEASUREMENTS: list[CommandMeasurement] = []


def _sanitize_arg(arg: str, workspace: Path | None) -> str:
    if workspace is not None:
        ws_str = str(workspace)
        if arg == ws_str:
            return "<workspace>"
        if ws_str in arg:
            return arg.replace(ws_str, "<workspace>")
    return arg


def run_measured(
    case_id: str,
    exe: Path | str,
    args: list[str],
    *,
    cwd: Path,
    workspace_for_display: Path | None = None,
    timeout_s: float = 60.0,
) -> CommandMeasurement:
    """Execute a subprocess using temporary files instead of OS pipes.

    On Windows 11, ``tracey`` auto-starts ``tracey daemon`` via ``CreateProcessW`` with
    ``bInheritHandles=TRUE`` (``crates/tracey/src/daemon/client.rs:431-452``). Pipe-based
    capture (``capture_output=True``) deadlocks waiting for pipe EOF held open by the
    detached daemon for 600s, whereas temporary file handles wait strictly on child process
    termination and return the true foreground CLI latency in milliseconds.
    """
    tool_name = Path(exe).stem if isinstance(exe, Path) else str(exe)
    cmd = [str(exe), *args]
    with tempfile.TemporaryFile() as out_f, tempfile.TemporaryFile() as err_f:
        t0 = time.perf_counter()
        completed = subprocess.run(
            cmd,
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=out_f,
            stderr=err_f,
            timeout=timeout_s,
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        out_f.seek(0)
        err_f.seek(0)
        stdout_text = out_f.read().decode("utf-8", errors="replace")
        stderr_text = err_f.read().decode("utf-8", errors="replace")

    record = CommandMeasurement(
        case_id=case_id,
        tool=tool_name,
        args=[_sanitize_arg(a, workspace_for_display or cwd) for a in args],
        exit_code=completed.returncode,
        elapsed_ms=elapsed_ms,
        stdout=stdout_text,
        stderr=stderr_text,
    )
    MEASUREMENTS.append(record)
    return record


def copy_baseline_crlf(dst: Path, *, add_bom_to_docs_and_code: bool = False) -> Path:
    ws = dst / "project"
    shutil.copytree(BASELINE_DIR, ws)
    for file_path in sorted(ws.rglob("*")):
        if not file_path.is_file():
            continue
        raw = file_path.read_bytes()
        if raw.startswith(UTF8_BOM):
            raw = raw[len(UTF8_BOM) :]
        text = raw.decode("utf-8")
        crlf_bytes = (
            text.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "\r\n").encode("utf-8")
        )
        rel_posix = file_path.relative_to(ws).as_posix()
        should_bom = add_bom_to_docs_and_code and (
            rel_posix.startswith("docs/")
            or rel_posix.startswith("src/")
            or rel_posix.startswith("tests/")
            or rel_posix.startswith("scripts/")
        )
        file_path.write_bytes((UTF8_BOM + crlf_bytes) if should_bom else crlf_bytes)
    return ws


def init_git_baseline(ws: Path, case_id: str) -> None:
    for git_args in (
        ["init", "-q"],
        ["config", "user.email", "bench@lulaby.local"],
        ["config", "user.name", "Suite01 Bench"],
        ["config", "core.autocrlf", "false"],
        ["config", "core.safecrlf", "false"],
        ["add", "."],
        ["commit", "-q", "-m", "Initialize baseline fixture"],
    ):
        res = run_measured(case_id, "git", list(git_args), cwd=ws)
        assert res.exit_code == 0, f"git {git_args} failed: {res.stderr}"


def _kill_workspace_tracey_daemons(ws: Path) -> None:
    local_app_data = os.environ.get("LOCALAPPDATA")
    if not local_app_data:
        return
    state_base = Path(local_app_data) / "tracey"
    if not state_base.is_dir():
        return
    ws_token = ws.resolve().name.encode("utf-8")
    for entry in state_base.iterdir():
        if not entry.is_dir():
            continue
        root_meta = entry / "project-root"
        pid_file = entry / "daemon.pid"
        try:
            if root_meta.exists() and ws_token in root_meta.read_bytes() and pid_file.exists():
                for line in pid_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if line.startswith("pid="):
                        pid = int(line.split("=", 1)[1].strip())
                        subprocess.run(
                            ["taskkill", "/F", "/PID", str(pid)],
                            stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            timeout=5,
                        )
        except OSError:
            continue


@contextlib.contextmanager
def tracey_session(ws: Path) -> Iterator[Path]:
    try:
        yield ws
    finally:
        if TRACEY_EXE.exists():
            subprocess.run(
                [str(TRACEY_EXE), "kill", str(ws)],
                cwd=ws,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
            )
            _kill_workspace_tracey_daemons(ws)
            subprocess.run(
                [str(TRACEY_EXE), "gc"],
                cwd=ws,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
            )


@pytest.fixture(scope="session", autouse=True)
def persist_session_telemetry() -> Iterator[None]:
    assert DOC_LATTICE_EXE.exists(), f"Missing doc-lattice binary at {DOC_LATTICE_EXE}"
    assert TRACEY_EXE.exists(), f"Missing tracey binary at {TRACEY_EXE}"
    yield
    TELEMETRY_OUT.parent.mkdir(parents=True, exist_ok=True)
    payload: dict[str, Any] = {
        "suite": "s01_doc_traceability",
        "total_measurements": len(MEASUREMENTS),
        "measurements": [asdict(m) for m in MEASUREMENTS],
    }
    TELEMETRY_OUT.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def test_01_positive_crlf_chain_and_polyglot_code(tmp_path: Path) -> None:
    """Positive case: intact CRLF document chain + 4 tracey-supported code surfaces return 0."""
    case_id = "case_01_positive_crlf"
    ws = copy_baseline_crlf(tmp_path, add_bom_to_docs_and_code=False)

    for md_rel in ("docs/REQUIREMENT-ZERO.md", "docs/ADR-001.md", "docs/SPEC-001.md"):
        raw = (ws / md_rel).read_bytes()
        assert not raw.startswith(UTF8_BOM)
        assert b"\r\n" in raw

    dl_check = run_measured(case_id, DOC_LATTICE_EXE, ["check", "--format", "json"], cwd=ws)
    assert dl_check.exit_code == 0, dl_check.stderr
    check_json = json.loads(dl_check.stdout)
    assert check_json["summary"] == {
        "OK": 6,
        "STALE": 0,
        "UNRECONCILED": 0,
        "BROKEN": 0,
        "AMBIGUOUS": 0,
    }

    dl_lint = run_measured(case_id, DOC_LATTICE_EXE, ["lint", "--format", "json"], cwd=ws)
    assert dl_lint.exit_code == 0, dl_lint.stderr
    lint_json = json.loads(dl_lint.stdout)
    assert lint_json["violations"] == []

    dl_links = run_measured(case_id, DOC_LATTICE_EXE, ["links"], cwd=ws)
    assert dl_links.exit_code == 0, dl_links.stderr

    dl_graph = run_measured(case_id, DOC_LATTICE_EXE, ["graph", "--format", "mermaid"], cwd=ws)
    assert dl_graph.exit_code == 0
    assert (
        "Sovereign Architectural Traceability Mandate" in dl_graph.stdout
        and "Polyglot Governance Enforcement Specification" in dl_graph.stdout
    )

    init_git_baseline(ws, case_id)
    with tracey_session(ws):
        tr_val = run_measured(case_id, TRACEY_EXE, ["query", "validate"], cwd=ws)
        assert tr_val.exit_code == 0, tr_val.stdout + tr_val.stderr

        tr_status = run_measured(case_id, TRACEY_EXE, ["query", "--json", "status"], cwd=ws)
        assert tr_status.exit_code == 0, tr_status.stderr
        status_data = json.loads(tr_status.stdout)
        impl = status_data["impls"][0]
        assert impl["totalRules"] == 4
        assert impl["coveredRules"] == 4
        assert impl["verifiedRules"] == 4
        assert impl["staleRules"] == 0

        tr_pre = run_measured(
            case_id, TRACEY_EXE, ["pre-commit", str(ws)], cwd=ws, workspace_for_display=ws
        )
        assert tr_pre.exit_code == 0, tr_pre.stderr


def test_02_positive_utf8_bom_crlf_fenced_docs_and_polyglot_code(tmp_path: Path) -> None:
    """Positive case with UTF-8 BOM + CRLF on YAML-fenced Markdown docs and polyglot code."""
    case_id = "case_02_positive_utf8_bom_crlf"
    ws = copy_baseline_crlf(tmp_path, add_bom_to_docs_and_code=True)

    for rel in (
        "docs/REQUIREMENT-ZERO.md",
        "docs/ADR-001.md",
        "docs/SPEC-001.md",
        "src/enforcer.py",
        "src/schema.ts",
        "src/digest.rs",
        "scripts/Invoke-Gate.ps1",
    ):
        raw = (ws / rel).read_bytes()
        assert raw.startswith(UTF8_BOM), f"Expected UTF-8 BOM on {rel}"
        assert b"\r\n" in raw, f"Expected CRLF on {rel}"

    dl_check = run_measured(case_id, DOC_LATTICE_EXE, ["check", "--format", "json"], cwd=ws)
    assert dl_check.exit_code == 0, dl_check.stderr
    assert json.loads(dl_check.stdout)["summary"]["OK"] == 6

    dl_lint = run_measured(case_id, DOC_LATTICE_EXE, ["lint"], cwd=ws)
    assert dl_lint.exit_code == 0

    dl_links = run_measured(case_id, DOC_LATTICE_EXE, ["links"], cwd=ws)
    assert dl_links.exit_code == 0

    init_git_baseline(ws, case_id)
    with tracey_session(ws):
        tr_val = run_measured(case_id, TRACEY_EXE, ["query", "validate"], cwd=ws)
        assert tr_val.exit_code == 0, tr_val.stdout + tr_val.stderr

        tr_status = run_measured(case_id, TRACEY_EXE, ["query", "--json", "status"], cwd=ws)
        assert tr_status.exit_code == 0
        impl = json.loads(tr_status.stdout)["impls"][0]
        assert impl["coveredRules"] == 4
        assert impl["verifiedRules"] == 4


def test_03_negative_doc_lattice_adr_drift_without_spec_update(tmp_path: Path) -> None:
    """Negative Case 1: modifying ADR-001.md without updating SPEC-001.md triggers exit code 1."""
    case_id = "case_03_negative_doc_drift"
    ws = copy_baseline_crlf(tmp_path)

    adr_path = ws / "docs" / "ADR-001.md"
    mutated = adr_path.read_bytes().decode("utf-8") + (
        "\r\n3. Mandatory Ed25519 attestation added to ADR-001 without reconciling SPEC-001.\r\n"
    )
    adr_path.write_bytes(mutated.encode("utf-8"))

    dl_check = run_measured(case_id, DOC_LATTICE_EXE, ["check", "--format", "json"], cwd=ws)
    assert dl_check.exit_code == 1
    payload = json.loads(dl_check.stdout)
    assert payload["summary"]["STALE"] == 2
    assert payload["summary"]["OK"] == 4
    stale_refs = sorted(e["target_ref"] for e in payload["edges"] if e["state"] == "STALE")
    assert stale_refs == ["adr-001", "adr-001#decision"]

    dl_impact = run_measured(
        case_id, DOC_LATTICE_EXE, ["impact", "adr-001", "--format", "json"], cwd=ws
    )
    assert dl_impact.exit_code == 0
    assert "spec-001" in dl_impact.stdout


def test_04_negative_doc_lattice_authority_ladder_violation(tmp_path: Path) -> None:
    """Negative Case: downstream 'derived' node deriving from weaker 'exploratory' ADR exits 1."""
    case_id = "case_04_negative_authority_ladder"
    ws = copy_baseline_crlf(tmp_path)

    adr_path = ws / "docs" / "ADR-001.md"
    content = adr_path.read_bytes().decode("utf-8").replace(
        "authority: binding", "authority: exploratory", 1
    )
    adr_path.write_bytes(content.encode("utf-8"))

    dl_lint = run_measured(case_id, DOC_LATTICE_EXE, ["lint", "--format", "json"], cwd=ws)
    assert dl_lint.exit_code == 1
    lint_data = json.loads(dl_lint.stdout)
    assert len(lint_data["violations"]) >= 1
    assert lint_data["violations"][0]["source_id"] == "spec-001"
    assert lint_data["violations"][0]["target_authority"] == "exploratory"


def test_05_negative_doc_lattice_broken_heading_fragment_link(tmp_path: Path) -> None:
    """Negative Case: broken relative Markdown heading fragment fails doc-lattice links (exit 1)."""
    case_id = "case_05_negative_broken_link"
    ws = copy_baseline_crlf(tmp_path)

    spec_path = ws / "docs" / "SPEC-001.md"
    content = spec_path.read_bytes().decode("utf-8").replace(
        "ADR-001.md#decision", "ADR-001.md#removed-heading", 1
    )
    spec_path.write_bytes(content.encode("utf-8"))

    dl_links = run_measured(case_id, DOC_LATTICE_EXE, ["links"], cwd=ws)
    assert dl_links.exit_code == 1
    output = dl_links.stdout + dl_links.stderr
    assert "#removed-heading" in output


def test_06_negative_doc_lattice_windows_reconcile_locking_unsupported(tmp_path: Path) -> None:
    """Windows 11 Defect: doc-lattice reconcile & --dry-run fail on win32 with exit code 2."""
    case_id = "case_06_windows_reconcile_defect"
    ws = copy_baseline_crlf(tmp_path)

    rec_write = run_measured(case_id, DOC_LATTICE_EXE, ["reconcile", "--all"], cwd=ws)
    assert rec_write.exit_code == 2
    assert "reconcile locking is not supported on this platform" in rec_write.stderr

    rec_dry = run_measured(case_id, DOC_LATTICE_EXE, ["reconcile", "--dry-run", "--all"], cwd=ws)
    assert rec_dry.exit_code == 2
    assert "reconcile locking is not supported on this platform" in rec_dry.stderr


def test_07_negative_doc_lattice_utf8_bom_comment_envelope_trap(tmp_path: Path) -> None:
    """Windows UTF-8 BOM Trap: BOM before <!-- doc-lattice --> envelope fails with exit code 2."""
    case_id = "case_07_utf8_bom_comment_envelope_trap"
    ws = copy_baseline_crlf(tmp_path)

    req_path = ws / "docs" / "REQUIREMENT-ZERO.md"
    lines = req_path.read_bytes().decode("utf-8").split("\r\n")
    assert lines[0] == "---"
    close_idx = lines.index("---", 1)
    lines[0] = "<!-- doc-lattice"
    lines[close_idx] = "-->"
    comment_envelope_bytes = UTF8_BOM + "\r\n".join(lines).encode("utf-8")
    req_path.write_bytes(comment_envelope_bytes)

    dl_check = run_measured(case_id, DOC_LATTICE_EXE, ["check"], cwd=ws)
    assert dl_check.exit_code == 2
    assert "FRONTMATTER_ERROR" in dl_check.stderr
    assert "byte-order mark" in dl_check.stderr


def test_08_negative_tracey_spec_modified_without_version_bump(tmp_path: Path) -> None:
    """Negative Case 2a: editing rule body in SPEC-001.md without +N bump fails tracey pre-commit."""
    case_id = "case_08_negative_tracey_no_bump"
    ws = copy_baseline_crlf(tmp_path)
    init_git_baseline(ws, case_id)

    spec_path = ws / "docs" / "SPEC-001.md"
    mutated = spec_path.read_bytes().decode("utf-8").replace(
        "constant-pass validation.",
        "constant-time cryptographic validation with strict 64-byte upper bound.",
        1,
    )
    spec_path.write_bytes(mutated.encode("utf-8"))
    run_measured(case_id, "git", ["add", "docs/SPEC-001.md"], cwd=ws)

    pre_fail = run_measured(
        case_id, TRACEY_EXE, ["pre-commit", str(ws)], cwd=ws, workspace_for_display=ws
    )
    assert pre_fail.exit_code == 1
    assert "gov.rust.digest" in pre_fail.stderr
    assert "version was not bumped" in pre_fail.stderr

    bump_ok = run_measured(
        case_id, TRACEY_EXE, ["bump", str(ws)], cwd=ws, workspace_for_display=ws
    )
    assert bump_ok.exit_code == 0
    bumped_bytes = spec_path.read_bytes()
    assert b"r[gov.rust.digest+2]" in bumped_bytes
    assert b"\r\n" in bumped_bytes

    pre_pass = run_measured(
        case_id, TRACEY_EXE, ["pre-commit", str(ws)], cwd=ws, workspace_for_display=ws
    )
    assert pre_pass.exit_code == 0


def test_09_negative_tracey_stale_code_annotations_after_spec_bump(tmp_path: Path) -> None:
    """Negative Case 2b: bumping rule to +2 in SPEC-001.md leaves v1 code stale (validate exits 1)."""
    case_id = "case_09_negative_tracey_stale_code"
    ws = copy_baseline_crlf(tmp_path)
    init_git_baseline(ws, case_id)

    spec_path = ws / "docs" / "SPEC-001.md"
    bumped = spec_path.read_bytes().decode("utf-8").replace(
        "r[gov.rust.digest]", "r[gov.rust.digest+2]", 1
    )
    spec_path.write_bytes(bumped.encode("utf-8"))

    with tracey_session(ws):
        val_fail = run_measured(case_id, TRACEY_EXE, ["query", "validate"], cwd=ws)
        assert val_fail.exit_code == 1
        assert "StaleRequirement" in val_fail.stdout
        assert "gov.rust.digest+2" in val_fail.stdout

        stale_json = run_measured(case_id, TRACEY_EXE, ["query", "--json", "stale"], cwd=ws)
        assert stale_json.exit_code == 0
        stale_data = json.loads(stale_json.stdout)
        assert stale_data["staleCount"] == 2


def test_10_negative_tracey_uncovered_and_untested_ci_exit_code_gap(tmp_path: Path) -> None:
    """Negative Case 2c: uncovered/untested rules are reported in JSON but CLI exits 0!"""
    case_id = "case_10_tracey_uncovered_exit_code_gap"
    ws = copy_baseline_crlf(tmp_path)
    init_git_baseline(ws, case_id)

    spec_path = ws / "docs" / "SPEC-001.md"
    spec_text = spec_path.read_bytes().decode("utf-8") + (
        "\r\nr[gov.orphan.unimplemented]\r\n"
        "Every deployment MUST emit a signed SBOM manifest before artifact promotion.\r\n"
    )
    spec_path.write_bytes(spec_text.encode("utf-8"))

    py_test = ws / "tests" / "test_enforcer.py"
    py_test.write_bytes(
        py_test.read_bytes()
        .decode("utf-8")
        .replace("# r[verify gov.python.hash]\r\n", "")
        .encode("utf-8")
    )

    with tracey_session(ws):
        uncov_json = run_measured(case_id, TRACEY_EXE, ["query", "--json", "uncovered"], cwd=ws)
        assert uncov_json.exit_code == 0
        assert json.loads(uncov_json.stdout)["uncoveredCount"] == 1

        untest_json = run_measured(case_id, TRACEY_EXE, ["query", "--json", "untested"], cwd=ws)
        assert untest_json.exit_code == 0
        # Tracey classifies impl==0 as 'uncovered' (1) and impl>0 && verify==0 as 'untested' (1)
        assert json.loads(untest_json.stdout)["untestedCount"] == 1

        # Prove the CI gate blind spot: validate --deny warnings, uncovered, and untested ALL exit 0!
        val_res = run_measured(
            case_id, TRACEY_EXE, ["query", "validate", "--deny", "warnings"], cwd=ws
        )
        assert val_res.exit_code == 0

        uncov_cli = run_measured(case_id, TRACEY_EXE, ["query", "uncovered"], cwd=ws)
        assert uncov_cli.exit_code == 0

        # Prove that `tracey validate --min-coverage 80` advertised in docs/_index.md does not exist
        bogus_cli = run_measured(
            case_id, TRACEY_EXE, ["validate", "--min-coverage", "80"], cwd=ws
        )
        assert bogus_cli.exit_code != 0

        # Prove that `tracey query validate <ROOT>` documented in cli-reference.md:188 fails parser!
        doc_mismatch_cli = run_measured(
            case_id, TRACEY_EXE, ["query", "validate", str(ws)], cwd=ws, workspace_for_display=ws
        )
        assert doc_mismatch_cli.exit_code == 1
        assert "unexpected argument" in doc_mismatch_cli.stderr


def test_11_negative_tracey_yaml_fifth_surface_unparseable_defect(tmp_path: Path) -> None:
    """5th Surface (.yml) Defect: including workflows/**/*.yml triggers IncludeUnparseableFile (exit 1)."""
    case_id = "case_11_tracey_yaml_surface_defect"
    ws = copy_baseline_crlf(tmp_path)
    init_git_baseline(ws, case_id)

    styx_path = ws / ".config" / "tracey" / "config.styx"
    styx_text = styx_path.read_bytes().decode("utf-8").replace(
        "scripts/**/*.ps1",
        "scripts/**/*.ps1\r\n          workflows/**/*.yml",
        1,
    )
    styx_path.write_bytes(styx_text.encode("utf-8"))

    with tracey_session(ws):
        val_yaml = run_measured(case_id, TRACEY_EXE, ["query", "validate"], cwd=ws)
        assert val_yaml.exit_code == 1
        assert "IncludeUnparseableFile" in val_yaml.stdout
        assert "gate.yml" in val_yaml.stdout


def test_12_edge_tracey_utf8_bom_on_styx_and_line1_comments(tmp_path: Path) -> None:
    """Windows UTF-8 BOM Edge Case: test BOM at byte 0 of config.styx and line-1 # comments."""
    case_id = "case_12_tracey_utf8_bom_line1_and_styx"
    ws = copy_baseline_crlf(tmp_path)
    init_git_baseline(ws, case_id)

    # Place # r[impl ...] at byte 0 immediately after UTF-8 BOM in .py and .ps1
    py_src = ws / "src" / "enforcer.py"
    py_src.write_bytes(
        UTF8_BOM
        + (
            "# r[impl gov.python.hash]\r\n"
            "import hashlib\r\n\r\n"
            "def canonical_sha256(text: str) -> str:\r\n"
            "    return hashlib.sha256(text.encode('utf-8')).hexdigest()[:32]\r\n"
        ).encode("utf-8")
    )

    ps1_src = ws / "scripts" / "Invoke-Gate.ps1"
    ps1_src.write_bytes(
        UTF8_BOM
        + (
            "# r[impl gov.powershell.hook]\r\n"
            "function Invoke-TraceabilityGate { param([int]$ExitCode) return ($ExitCode -eq 0) }\r\n"
        ).encode("utf-8")
    )

    with tracey_session(ws):
        line1_status = run_measured(case_id, TRACEY_EXE, ["query", "--json", "status"], cwd=ws)
        assert line1_status.exit_code == 0
        impl_before_styx_bom = json.loads(line1_status.stdout)["impls"][0]
        assert impl_before_styx_bom["totalRules"] == 4

    # Now prepend UTF-8 BOM to .config/tracey/config.styx in a fresh workspace
    ws_styx = copy_baseline_crlf(tmp_path / "styx_bom")
    init_git_baseline(ws_styx, case_id)
    styx_file = ws_styx / ".config" / "tracey" / "config.styx"
    styx_file.write_bytes(UTF8_BOM + styx_file.read_bytes())

    with tracey_session(ws_styx):
        styx_status = run_measured(case_id, TRACEY_EXE, ["query", "status"], cwd=ws_styx)
        assert styx_status.exit_code == 0


def test_13_windows_pipe_inheritance_hang_on_tracey_daemon_autostart(tmp_path: Path) -> None:
    """Windows 11 Defect: cold tracey daemon inherits parent's stdout/stderr pipe handles."""
    case_id = "case_13_windows_pipe_inheritance_hang"
    ws = copy_baseline_crlf(tmp_path)
    init_git_baseline(ws, case_id)

    proc: subprocess.Popen[bytes] | None = None
    reader: threading.Thread | None = None
    try:
        with tracey_session(ws):
            t0 = time.perf_counter()
            proc = subprocess.Popen(
                [str(TRACEY_EXE), "query", "validate"],
                cwd=ws,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            # Foreground CLI itself exits 0 quickly (~150 ms)
            fg_exit = proc.wait(timeout=10.0)
            fg_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            assert fg_exit == 0

            # Yet stdout pipe EOF blocks because the detached daemon inherited the pipe handle!
            assert proc.stdout is not None
            captured: list[bytes] = []
            reader = threading.Thread(target=lambda: captured.append(proc.stdout.read()), daemon=True)
            reader.start()
            reader.join(timeout=0.5)
            pipe_still_held_after_cli_exit = reader.is_alive()
            assert pipe_still_held_after_cli_exit is True

            MEASUREMENTS.append(
                CommandMeasurement(
                    case_id=case_id,
                    tool="tracey-pipe-inheritance",
                    args=["query", "validate"],
                    exit_code=fg_exit,
                    elapsed_ms=fg_ms,
                    stdout="Foreground CLI exited 0 while stdout pipe remained open (no EOF)",
                    stderr="Detached tracey daemon inherited Win32 pipe handle (bInheritHandles=TRUE)",
                )
            )
    finally:
        if reader is not None:
            reader.join(timeout=3.0)
        if proc is not None:
            if proc.stdout is not None:
                proc.stdout.close()
            if proc.stderr is not None:
                proc.stderr.close()


if __name__ == "__main__":
    raise SystemExit(pytest.main([str(Path(__file__).resolve()), "-v", *sys.argv[1:]]))
