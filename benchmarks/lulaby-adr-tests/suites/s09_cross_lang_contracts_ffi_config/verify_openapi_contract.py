#!/usr/bin/env python3
"""Blind Spot 1 verifier: HTTP/OpenAPI cross-service contract gate wrapping tufin/oasdiff.

Enforces --fail-on ERR and --allow-external-refs=false so breaking contract changes
cannot silently return exit code 0 in CI pipelines.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

SUITE_DIR = Path(__file__).resolve().parent
BENCH_ROOT = SUITE_DIR.parent.parent
DEFAULT_OASDIFF_BIN = BENCH_ROOT / ".bench-tools" / "s09" / ("oasdiff.exe" if sys.platform == "win32" else "oasdiff")


def detect_encoding_anomaly(spec_path: Path) -> str | None:
    """Detect UTF-16 BOM or NUL-byte corruption that breaks non-Go OpenAPI consumers."""
    raw = spec_path.read_bytes()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "utf16_bom_detected"
    if b"\x00" in raw:
        return "nul_byte_binary_or_utf16_content"
    return None


def get_oasdiff_version(oasdiff_bin: Path = DEFAULT_OASDIFF_BIN) -> str:
    proc = subprocess.run(
        [str(oasdiff_bin), "--version"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"oasdiff --version failed ({proc.returncode}): {proc.stderr.strip()}")
    return proc.stdout.strip()


def run_oasdiff_breaking(
    base_spec: Path,
    revision_spec: Path,
    *,
    oasdiff_bin: Path = DEFAULT_OASDIFF_BIN,
    fail_on: str | None = "ERR",
    reject_utf16: bool = True,
) -> dict[str, Any]:
    """Run oasdiff breaking check and return structured telemetry."""
    t0 = time.perf_counter()
    if not oasdiff_bin.is_file():
        return {
            "returncode": 2,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "issues": [{"id": "missing_oasdiff_binary", "text": f"Binary not found: {oasdiff_bin.name}"}],
            "raw_stdout": "",
            "raw_stderr": "missing oasdiff binary",
        }

    if reject_utf16:
        for label, target in (("base", base_spec), ("revision", revision_spec)):
            anomaly = detect_encoding_anomaly(target)
            if anomaly is not None:
                return {
                    "returncode": 2,
                    "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                    "issues": [{"id": anomaly, "target": label, "file": target.name}],
                    "raw_stdout": "",
                    "raw_stderr": f"Encoding violation ({anomaly}) in {target.name}",
                }

    cmd = [
        str(oasdiff_bin),
        "breaking",
        str(base_spec),
        str(revision_spec),
        "--allow-external-refs=false",
        "-f",
        "json",
    ]
    if fail_on:
        cmd.extend(["--fail-on", fail_on])

    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    issues: list[dict[str, Any]] = []
    stdout_stripped = proc.stdout.strip()
    if stdout_stripped:
        try:
            parsed = json.loads(stdout_stripped)
            if isinstance(parsed, list):
                issues = parsed
        except json.JSONDecodeError:
            issues = [{"id": "unparsed_output", "text": stdout_stripped[:400]}]

    return {
        "returncode": proc.returncode,
        "elapsed_ms": elapsed_ms,
        "issue_count": len(issues),
        "issue_ids": [str(item.get("id", "unknown")) for item in issues],
        "issues": issues,
        "raw_stdout": proc.stdout,
        "raw_stderr": proc.stderr,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify OpenAPI contract compatibility via tufin/oasdiff.")
    parser.add_argument("base", type=Path, help="Baseline OpenAPI spec")
    parser.add_argument("revision", type=Path, help="Candidate OpenAPI spec")
    parser.add_argument("--fail-on", default="ERR", choices=["ERR", "WARN", "NONE"], help="Severity threshold")
    args = parser.parse_args(argv)

    threshold = None if args.fail_on == "NONE" else args.fail_on
    result = run_oasdiff_breaking(args.base.resolve(), args.revision.resolve(), fail_on=threshold)
    print(
        json.dumps(
            {
                "returncode": result["returncode"],
                "elapsed_ms": result["elapsed_ms"],
                "issue_count": result.get("issue_count", 0),
                "issue_ids": result.get("issue_ids", []),
            },
            indent=2,
        )
    )
    return int(result["returncode"])


if __name__ == "__main__":
    raise SystemExit(main())
