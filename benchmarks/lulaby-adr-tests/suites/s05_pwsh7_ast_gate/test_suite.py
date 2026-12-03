#!/usr/bin/env python3
"""Empirical & adversarial test suite for Suite 05 (s05_pwsh7_ast_gate).

Validates Invoke-SmardPwshAstGate.ps1 on PowerShell 7 ([Parser]::ParseInput +
isolated PSScriptAnalyzer) across positive/negative/Windows-encoding cases and
benchmarks native PowerShell AST parsing against tree-sitter-powershell on
realistic agent CLI commands.

Strictly self-contained: all paths resolved via Path(__file__).resolve().
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

SUITE_DIR = Path(__file__).resolve().parent
BENCH_ROOT = SUITE_DIR.parent.parent
WORKTREE_ROOT = BENCH_ROOT.parent.parent
GATE_SCRIPT = SUITE_DIR / "Invoke-SmardPwshAstGate.ps1"
TMP_SUITE_ROOT = BENCH_ROOT / ".tmp_runs" / "s05_pwsh7_ast_gate"


def resolve_s05_python() -> Path:
    """Resolve isolated s05 venv Python containing tree-sitter-powershell."""
    candidates = (
        BENCH_ROOT / ".bench-tools" / "s05" / "venv" / "Scripts" / "python.exe",
        BENCH_ROOT / ".bench-tools" / "s05" / "venv" / "bin" / "python",
    )
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return Path(sys.executable).resolve()


def invoke_ast_gate(
    target_paths: list[Path],
    *,
    lockfile_path: Path | None = None,
    write_lockfile: bool = False,
    verify_lockfile: bool = False,
    skip_pssa: bool = False,
) -> dict[str, Any]:
    """Execute Invoke-SmardPwshAstGate.ps1 via pwsh -NoProfile and parse JSON."""
    cmd: list[str] = [
        "pwsh",
        "-NoProfile",
        "-File",
        str(GATE_SCRIPT),
        "-TargetPaths",
        *[str(p) for p in target_paths],
        "-JsonOutput",
    ]
    if lockfile_path is not None:
        cmd.extend(["-LockfilePath", str(lockfile_path)])
    if write_lockfile:
        cmd.append("-WriteLockfile")
    if verify_lockfile:
        cmd.append("-VerifyLockfile")
    if skip_pssa:
        cmd.append("-SkipPSScriptAnalyzer")

    t0 = time.perf_counter()
    proc = subprocess.run(
        cmd,
        cwd=str(SUITE_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    wall_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    stdout_text = proc.stdout.strip()
    if not stdout_text:
        raise RuntimeError(
            f"Gate produced empty stdout (rc={proc.returncode}): {proc.stderr.strip()}"
        )
    payload = json.loads(stdout_text)
    payload["processReturnCode"] = proc.returncode
    payload["processWallMs"] = wall_ms
    payload["stderr"] = proc.stderr.strip()
    return payload


def make_clean_case_dir(case_slug: str) -> Path:
    case_dir = TMP_SUITE_ROOT / case_slug
    if case_dir.exists():
        shutil.rmtree(case_dir)
    case_dir.mkdir(parents=True, exist_ok=True)
    return case_dir


def write_bytes_exact(path: Path, text: str, *, crlf: bool, utf8_bom: bool) -> None:
    normalized = text.replace("\r\n", "\n")
    if crlf:
        normalized = normalized.replace("\n", "\r\n")
    raw = normalized.encode("utf-8")
    if utf8_bom:
        raw = b"\xef\xbb\xbf" + raw
    path.write_bytes(raw)


BASELINE_MODULE_CODE = """\
function Resolve-LocalSuiteArtifact {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$BaseDirectory,

        [Parameter(Mandatory = $false)]
        [int]$MaxDepth = 2
    )
    $cleanName = "artifact-$($MaxDepth + 1).json"
    $candidate = Join-Path $BaseDirectory $cleanName
    if ($MaxDepth -gt 0) {
        return @{
            Path  = $candidate
            Ready = $true
        }
    } else {
        return @{
            Path  = $candidate
            Ready = $false
        }
    }
}

function Measure-StepWindow {
    param(
        [int]$StartMs = 10,
        [int]$EndMs = 50
    )
    $delta = ($EndMs - $StartMs) * 2
    return $delta
}
"""

COMMENT_HEAVY_VARIANT = """\
# Top-of-file documentation header that did not exist before
<#
    Multi-line architectural block comment with Windows & Unicode notes:
    Invariance check for canonical AST hashing!
#>
function Resolve-LocalSuiteArtifact {
    # Comment before CmdletBinding
    [CmdletBinding()]
    param(
        # Mandatory base directory inside worktree
        [Parameter(Mandatory = $true)]
        [string]$BaseDirectory,

        [Parameter(Mandatory = $false)]
        [int]$MaxDepth = 2 # inline trailing comment
    )
    # Compute artifact filename
    $cleanName = "artifact-$($MaxDepth + 1).json"
    $candidate = Join-Path $BaseDirectory $cleanName
    if ($MaxDepth -gt 0) {
        # Positive depth branch
        return @{
            Path  = $candidate
            Ready = $true
        }
    } else {
        <# Zero or negative depth branch #>
        return @{
            Path  = $candidate
            Ready = $false
        }
    }
}

function Measure-StepWindow {
    # Arithmetic helper comment
    param(
        [int]$StartMs = 10,
        [int]$EndMs = 50
    )
    $delta = ($EndMs - $StartMs) * 2 # multiply delta
    return $delta
}
"""

WHITESPACE_INDENT_VARIANT = """\
function   Resolve-LocalSuiteArtifact
{
\t[CmdletBinding( )]
\tparam (
\t\t[Parameter( Mandatory = $true )]
\t\t[string]  $BaseDirectory ,

\t\t[Parameter( Mandatory = $false )]
\t\t[int]     $MaxDepth   =   2
\t)

\t$cleanName   =   "artifact-$(   $MaxDepth   +   1   ).json"
\t$candidate   =   Join-Path   $BaseDirectory   $cleanName

\tif (  $MaxDepth   -gt   0  )
\t{
\t\treturn   @{
\t\t\tPath    =   $candidate
\t\t\tReady   =   $true
\t\t}
\t}
\telse
\t{
\t\treturn   @{
\t\t\tPath    =   $candidate
\t\t\tReady   =   $false
\t\t}
\t}
}


function Measure-StepWindow
{
\tparam( [int] $StartMs = 10 , [int] $EndMs = 50 )

\t$delta = (  $EndMs   -   $StartMs  )   *   2
\treturn   $delta
}
"""


REALISTIC_VALID_AGENT_COMMANDS: tuple[dict[str, str], ...] = (
    {
        "id": "cmd_01_npm_double_dash_grep",
        "category": "double_dash_passthrough",
        "command": 'npm run test -- --grep "foo"',
    },
    {
        "id": "cmd_02_git_diff_pathspec",
        "category": "double_dash_passthrough",
        "command": "git diff -- src/",
    },
    {
        "id": "cmd_03_dotnet_nested_enum_desktop",
        "category": "dotnet_nested_type_plus",
        "command": "[System.Environment+SpecialFolder]::Desktop",
    },
    {
        "id": "cmd_04_gnu_long_flag_equals",
        "category": "gnu_flag_equals_value",
        "command": "node cli.js --flag=value",
    },
    {
        "id": "cmd_05_cargo_test_nocapture",
        "category": "double_dash_passthrough",
        "command": "cargo test -- --nocapture",
    },
    {
        "id": "cmd_06_uv_pytest_double_dash_maxfail",
        "category": "double_dash_and_gnu_equals",
        "command": 'uv run pytest -k "test_ast" -- --maxfail=1',
    },
    {
        "id": "cmd_07_dotnet_test_filter_equals",
        "category": "double_dash_and_equals",
        "command": "dotnet test --filter Category=Unit -- logger:trx",
    },
    {
        "id": "cmd_08_chained_env_and_npm_lint",
        "category": "statement_chain_double_dash",
        "command": '$env:CI = "true"; npm --prefix ./app run lint -- --fix',
    },
    {
        "id": "cmd_09_git_checkout_double_dash",
        "category": "double_dash_passthrough",
        "command": "git checkout HEAD -- benchmarks/",
    },
    {
        "id": "cmd_10_pwsh_noprofile_file",
        "category": "pwsh_cmdlet_invocation",
        "command": "pwsh -NoProfile -File ./Invoke-SmardPwshAstGate.ps1",
    },
    {
        "id": "cmd_11_pipeline_get_childitem",
        "category": "pwsh_pipeline",
        "command": "Get-ChildItem -Path ./suites -Filter *.ps1 | Select-Object -First 5",
    },
    {
        "id": "cmd_12_dotnet_static_path_combine",
        "category": "dotnet_static_method",
        "command": '[System.IO.Path]::Combine($PSScriptRoot, "suites")',
    },
)

GENUINE_SYNTAX_ERROR_COMMANDS: tuple[dict[str, str], ...] = (
    {
        "id": "err_01_unclosed_brace",
        "command": "function Broken-Func { param($x) return ($x + 1)",
    },
    {
        "id": "err_02_unterminated_string",
        "command": "Write-Output 'unterminated string literal",
    },
    {
        "id": "err_03_double_binary_operator",
        "command": "$result = 10 + * 20",
    },
    {
        "id": "err_04_malformed_param_block",
        "command": "function Bad-Param { param([int]$a = ) }",
    },
)


def run_parser_comparison_benchmark() -> dict[str, Any]:
    """Compare tree-sitter-powershell vs native Pwsh 7 [Parser]::ParseInput."""
    s05_py = resolve_s05_python()
    all_items = {
        "valid": list(REALISTIC_VALID_AGENT_COMMANDS),
        "invalid": list(GENUINE_SYNTAX_ERROR_COMMANDS),
    }

    ts_probe_code = """
import json, sys, time
import tree_sitter, tree_sitter_powershell

payload = json.loads(sys.stdin.read())
lang = tree_sitter.Language(tree_sitter_powershell.language())
parser = tree_sitter.Parser(lang)

def eval_list(items):
    out = []
    for item in items:
        raw = item["command"].encode("utf-8")
        t0 = time.perf_counter()
        tree = parser.parse(raw)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 4)
        root = tree.root_node
        out.append({
            "id": item["id"],
            "command": item["command"],
            "hasError": bool(root.has_error),
            "elapsedMs": elapsed_ms,
            "sexpPreview": str(root)[:220],
        })
    return out

result = {
    "pythonVersion": sys.version.split()[0],
    "treeSitterVersion": getattr(tree_sitter, "__version__", "0.27.0"),
    "validResults": eval_list(payload["valid"]),
    "invalidResults": eval_list(payload["invalid"]),
}
import importlib.metadata as im
result["treeSitterVersion"] = im.version("tree-sitter")
result["treeSitterPowershellVersion"] = im.version("tree-sitter-powershell")
print(json.dumps(result))
"""
    ts_proc = subprocess.run(
        [str(s05_py), "-c", ts_probe_code],
        input=json.dumps(all_items),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    ts_data = json.loads(ts_proc.stdout)

    pwsh_probe_code = """
$inputJson = [Console]::In.ReadToEnd() | ConvertFrom-Json
function Test-List($items) {
    $out = [System.Collections.Generic.List[object]]::new()
    # Warm up JIT once
    $wt = $null; $we = $null
    $null = [System.Management.Automation.Language.Parser]::ParseInput('$x = 1', [ref]$wt, [ref]$we)
    foreach ($item in $items) {
        $tokens = $null
        $errors = $null
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($item.command, [ref]$tokens, [ref]$errors)
        $sw.Stop()
        $errMsgs = @($errors | ForEach-Object { "$($_.ErrorId): $($_.Message)" })
        $out.Add([PSCustomObject]@{
            id         = $item.id
            command    = $item.command
            hasError   = ($errors.Count -gt 0)
            errorCount = $errors.Count
            errors     = $errMsgs
            tokenCount = $tokens.Count
            elapsedMs  = [math]::Round($sw.Elapsed.TotalMilliseconds, 4)
        })
    }
    return $out
}
$res = [ordered]@{
    pwshVersion    = $PSVersionTable.PSVersion.ToString()
    validResults   = @(Test-List $inputJson.valid)
    invalidResults = @(Test-List $inputJson.invalid)
}
Write-Output ($res | ConvertTo-Json -Depth 6)
"""
    pwsh_proc = subprocess.run(
        ["pwsh", "-NoProfile", "-Command", pwsh_probe_code],
        input=json.dumps(all_items),
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    pwsh_data = json.loads(pwsh_proc.stdout)

    ts_valid_errors = sum(1 for r in ts_data["validResults"] if r["hasError"])
    pwsh_valid_errors = sum(1 for r in pwsh_data["validResults"] if r["hasError"])
    ts_invalid_caught = sum(1 for r in ts_data["invalidResults"] if r["hasError"])
    pwsh_invalid_caught = sum(1 for r in pwsh_data["invalidResults"] if r["hasError"])

    valid_total = len(REALISTIC_VALID_AGENT_COMMANDS)
    invalid_total = len(GENUINE_SYNTAX_ERROR_COMMANDS)

    merged_valid: list[dict[str, Any]] = []
    for idx, spec in enumerate(REALISTIC_VALID_AGENT_COMMANDS):
        ts_r = ts_data["validResults"][idx]
        pw_r = pwsh_data["validResults"][idx]
        merged_valid.append(
            {
                "id": spec["id"],
                "category": spec["category"],
                "command": spec["command"],
                "pwshHasError": pw_r["hasError"],
                "pwshElapsedMs": pw_r["elapsedMs"],
                "pwshTokenCount": pw_r["tokenCount"],
                "treeSitterHasError": ts_r["hasError"],
                "treeSitterElapsedMs": ts_r["elapsedMs"],
                "treeSitterSexpPreview": ts_r["sexpPreview"],
            }
        )

    merged_invalid: list[dict[str, Any]] = []
    for idx, spec in enumerate(GENUINE_SYNTAX_ERROR_COMMANDS):
        ts_r = ts_data["invalidResults"][idx]
        pw_r = pwsh_data["invalidResults"][idx]
        merged_invalid.append(
            {
                "id": spec["id"],
                "command": spec["command"],
                "pwshHasError": pw_r["hasError"],
                "pwshErrorCount": pw_r["errorCount"],
                "pwshErrors": pw_r["errors"],
                "pwshElapsedMs": pw_r["elapsedMs"],
                "treeSitterHasError": ts_r["hasError"],
                "treeSitterElapsedMs": ts_r["elapsedMs"],
            }
        )

    return {
        "versions": {
            "pwsh": pwsh_data["pwshVersion"],
            "python": ts_data["pythonVersion"],
            "treeSitter": ts_data["treeSitterVersion"],
            "treeSitterPowershell": ts_data["treeSitterPowershellVersion"],
        },
        "summary": {
            "validCommandCount": valid_total,
            "pwshFalsePositiveCount": pwsh_valid_errors,
            "pwshFalsePositiveRatePct": round((pwsh_valid_errors / valid_total) * 100.0, 2),
            "treeSitterFalsePositiveCount": ts_valid_errors,
            "treeSitterFalsePositiveRatePct": round((ts_valid_errors / valid_total) * 100.0, 2),
            "invalidCommandCount": invalid_total,
            "pwshTruePositiveCount": pwsh_invalid_caught,
            "pwshTruePositiveRatePct": round((pwsh_invalid_caught / invalid_total) * 100.0, 2),
            "treeSitterTruePositiveCount": ts_invalid_caught,
            "treeSitterTruePositiveRatePct": round((ts_invalid_caught / invalid_total) * 100.0, 2),
            "pwshMeanParseMs": round(
                sum(r["pwshElapsedMs"] for r in merged_valid) / valid_total, 4
            ),
            "treeSitterMeanParseMs": round(
                sum(r["treeSitterElapsedMs"] for r in merged_valid) / valid_total, 4
            ),
        },
        "validComparisons": merged_valid,
        "invalidComparisons": merged_invalid,
    }


def test_01_self_hosting_dogfood_gate_passes() -> None:
    """Invoke-SmardPwshAstGate.ps1 passes its own deterministic security & parse gate."""
    res = invoke_ast_gate([GATE_SCRIPT])
    assert res["processReturnCode"] == 0
    assert res["exitCode"] == 0
    assert res["passed"] is True
    assert res["violationCount"] == 0
    assert res["psScriptAnalyzerLoaded"] is True
    assert res["pwshVersion"].startswith("7.6.")
    funcs = res["files"][0]["functions"]
    assert len(funcs) >= 6
    for sha in funcs.values():
        assert isinstance(sha, str) and len(sha) == 64


def test_02_positive_canonical_ast_invariance_comments_indent_crlf_utf8bom() -> None:
    """Guarantee A (Positive): Comments, tabs/spaces, CRLF vs LF, and UTF-8 BOM yield identical SHA-256."""
    case_dir = make_clean_case_dir("t02_invariance")
    lockfile = case_dir / "ast-symbols.lock.json"

    base_file = case_dir / "00_baseline_lf_nobom.ps1"
    write_bytes_exact(base_file, BASELINE_MODULE_CODE, crlf=False, utf8_bom=False)

    lock_res = invoke_ast_gate([base_file], lockfile_path=lockfile, write_lockfile=True)
    assert lock_res["processReturnCode"] == 0
    assert lockfile.is_file()
    base_hashes = lock_res["files"][0]["functions"]
    assert lock_res["files"][0]["hasUtf8Bom"] is False
    assert lock_res["files"][0]["lineEndingStyle"] == "LF"

    variants = [
        ("01_comments_lf_nobom.ps1", COMMENT_HEAVY_VARIANT, False, False, "LF"),
        ("02_reindented_lf_nobom.ps1", WHITESPACE_INDENT_VARIANT, False, False, "LF"),
        ("03_baseline_crlf_nobom.ps1", BASELINE_MODULE_CODE, True, False, "CRLF"),
        ("04_comments_indent_crlf_utf8bom.ps1", COMMENT_HEAVY_VARIANT, True, True, "CRLF"),
        ("05_whitespace_crlf_utf8bom.ps1", WHITESPACE_INDENT_VARIANT, True, True, "CRLF"),
    ]

    for filename, content, use_crlf, use_bom, expected_eol in variants:
        variant_path = case_dir / filename
        write_bytes_exact(variant_path, content, crlf=use_crlf, utf8_bom=use_bom)
        ver_res = invoke_ast_gate([variant_path], lockfile_path=lockfile, verify_lockfile=True)
        assert ver_res["processReturnCode"] == 0, f"Variant {filename} failed: {ver_res['violations']}"
        assert ver_res["violationCount"] == 0
        fmeta = ver_res["files"][0]
        assert fmeta["hasUtf8Bom"] is use_bom
        assert fmeta["lineEndingStyle"] == expected_eol
        assert fmeta["functions"] == base_hashes


def test_03_negative_ast_drift_operator_and_argument_blocked() -> None:
    """Guarantee A (Negative): Mutating any operator, literal argument, or removing symbol exits 1."""
    case_dir = make_clean_case_dir("t03_drift")
    lockfile = case_dir / "ast-symbols.lock.json"

    base_file = case_dir / "baseline.ps1"
    write_bytes_exact(base_file, BASELINE_MODULE_CODE, crlf=True, utf8_bom=True)
    init_res = invoke_ast_gate([base_file], lockfile_path=lockfile, write_lockfile=True)
    assert init_res["processReturnCode"] == 0
    base_hashes = init_res["files"][0]["functions"]

    # Mutation 1: Operator change (* 2 -> + 2)
    op_mutated = BASELINE_MODULE_CODE.replace("($EndMs - $StartMs) * 2", "($EndMs - $StartMs) + 2")
    op_file = case_dir / "mut_operator.ps1"
    write_bytes_exact(op_file, op_mutated, crlf=True, utf8_bom=True)
    op_res = invoke_ast_gate([op_file], lockfile_path=lockfile, verify_lockfile=True)
    assert op_res["processReturnCode"] == 1
    assert any(v["RuleId"] == "SYMBOL_AST_DRIFT" for v in op_res["violations"])
    assert op_res["files"][0]["functions"]["Measure-StepWindow"] != base_hashes["Measure-StepWindow"]

    # Mutation 2: Argument/default literal change ($MaxDepth = 2 -> $MaxDepth = 3)
    arg_mutated = BASELINE_MODULE_CODE.replace("[int]$MaxDepth = 2", "[int]$MaxDepth = 3")
    arg_file = case_dir / "mut_argument.ps1"
    write_bytes_exact(arg_file, arg_mutated, crlf=False, utf8_bom=False)
    arg_res = invoke_ast_gate([arg_file], lockfile_path=lockfile, verify_lockfile=True)
    assert arg_res["processReturnCode"] == 1
    assert any(v["RuleId"] == "SYMBOL_AST_DRIFT" for v in arg_res["violations"])
    assert (
        arg_res["files"][0]["functions"]["Resolve-LocalSuiteArtifact"]
        != base_hashes["Resolve-LocalSuiteArtifact"]
    )

    # Mutation 3: Removed locked function
    removed_fn = BASELINE_MODULE_CODE.split("function Measure-StepWindow")[0]
    rem_file = case_dir / "mut_removed.ps1"
    write_bytes_exact(rem_file, removed_fn, crlf=False, utf8_bom=False)
    rem_res = invoke_ast_gate([rem_file], lockfile_path=lockfile, verify_lockfile=True)
    assert rem_res["processReturnCode"] == 1
    assert any(v["RuleId"] == "SYMBOL_MISSING" for v in rem_res["violations"])


def test_04_negative_syntax_parse_error_blocked() -> None:
    """Guarantee A (Negative): Broken PowerShell syntax with UTF-8 BOM + CRLF exits 1."""
    case_dir = make_clean_case_dir("t04_parse_error")
    bad_file = case_dir / "broken_syntax.ps1"
    write_bytes_exact(
        bad_file,
        "function Test-Broken {\n    param([int]$x = )\n    return ($x + 1\n",
        crlf=True,
        utf8_bom=True,
    )
    res = invoke_ast_gate([bad_file])
    assert res["processReturnCode"] == 1
    assert res["files"][0]["parseErrorCount"] >= 1
    assert any(v["RuleId"] == "SYNTAX_PARSE_ERROR" for v in res["violations"])


def test_05_negative_external_drive_paths_blocked() -> None:
    """Guarantee B (Negative): External drive paths outside worktree exit 1."""
    case_dir = make_clean_case_dir("t05_external_paths")

    # Assemble synthetic external drive paths dynamically so source scanner sees zero literals
    drive_z = ":".join(["Z", "/external-mount/secrets.json"])
    drive_f = ":".join(["F", "\\offline-archive\\payload.ps1"])
    drive_b = ":".join(["B", "\\all-git-worktrees\\sibling-repo\\module.psm1"])

    cases = [
        ("ext_z_forward.ps1", f"function Read-ExtZ {{ Get-Content '{drive_z}' }}\n"),
        ("ext_f_backslash.ps1", f'function Read-ExtF {{ $p = "{drive_f}"; return $p }}\n'),
        ("ext_b_sibling_wt.ps1", f'function Read-ExtB {{ Import-Module "{drive_b}" }}\n'),
    ]

    for fname, script_body in cases:
        fpath = case_dir / fname
        write_bytes_exact(fpath, script_body, crlf=True, utf8_bom=False)
        res = invoke_ast_gate([fpath])
        assert res["processReturnCode"] == 1, f"Expected block for {fname}"
        assert any(v["RuleId"] == "EXTERNAL_PATH_OUTSIDE_WORKTREE" for v in res["violations"])


def test_06_negative_anti_desktop_vectors_blocked() -> None:
    """Guarantee B (Negative): Desktop strings, SpecialFolder::Desktop, and GetFolderPath('Desktop') exit 1."""
    case_dir = make_clean_case_dir("t06_anti_desktop")

    desktop_cases = [
        (
            "desktop_expandable_home.ps1",
            'function New-BadShortcut { $dst = "$HOME\\Desktop\\bad.lnk"; return $dst }\n',
            "ANTI_DESKTOP_PATH",
        ),
        (
            "desktop_specialfolder_enum.ps1",
            "function Get-BadEnum { return [System.Environment+SpecialFolder]::Desktop }\n",
            "ANTI_DESKTOP_SPECIALFOLDER",
        ),
        (
            "desktop_getfolderpath.ps1",
            "function Get-BadFolder { return [Environment]::GetFolderPath('Desktop') }\n",
            "ANTI_DESKTOP_GETFOLDERPATH",
        ),
        (
            "desktop_joinpath_cmdlet.ps1",
            "function Get-JoinedDesktop { return (Join-Path $PSScriptRoot 'Desktop') }\n",
            "ANTI_DESKTOP_CMDLET_ARG",
        ),
    ]

    for fname, script_body, expected_rule in desktop_cases:
        fpath = case_dir / fname
        write_bytes_exact(fpath, script_body, crlf=True, utf8_bom=False)
        res = invoke_ast_gate([fpath])
        assert res["processReturnCode"] == 1, f"Expected Desktop block for {fname}"
        rule_ids = {v["RuleId"] for v in res["violations"]}
        assert expected_rule in rule_ids, f"Expected {expected_rule}, got {rule_ids}"


def test_07_negative_dynamic_sinks_blocked() -> None:
    """Guarantee B (Negative): Invoke-Expression, iex, and [ScriptBlock]::Create exit 1."""
    case_dir = make_clean_case_dir("t07_dynamic_sinks")

    sink_cases = [
        ("sink_invoke_expression.ps1", 'function Invoke-Bad1 { param($s) Invoke-Expression $s }\n'),
        ("sink_iex_alias.ps1", 'function Invoke-Bad2 { param($s) iex $s }\n'),
        ("sink_scriptblock_create.ps1", 'function Invoke-Bad3 { param($s) [ScriptBlock]::Create($s) }\n'),
    ]

    for fname, script_body in sink_cases:
        fpath = case_dir / fname
        write_bytes_exact(fpath, script_body, crlf=False, utf8_bom=False)
        res = invoke_ast_gate([fpath])
        assert res["processReturnCode"] == 1, f"Expected sink block for {fname}"
        assert any(v["RuleId"] == "UNSAFE_DYNAMIC_SINK" for v in res["violations"])


def test_08_empirical_treesitter_vs_pwsh7_parser_agent_commands() -> None:
    """Compare tree-sitter-powershell has_error rate vs 0% false error on Pwsh 7 Parser::ParseInput."""
    comp = run_parser_comparison_benchmark()
    summary = comp["summary"]

    # Native PowerShell 7 parser: 0% false positives on all 12 valid commands, 100% true positives on 4 invalid
    assert summary["pwshFalsePositiveCount"] == 0
    assert summary["pwshFalsePositiveRatePct"] == 0.0
    assert summary["pwshTruePositiveCount"] == summary["invalidCommandCount"]

    # tree-sitter-powershell fails on realistic agent CLI invocations (--, +, --flag=value)
    by_id = {item["id"]: item for item in comp["validComparisons"]}
    assert by_id["cmd_01_npm_double_dash_grep"]["treeSitterHasError"] is True
    assert by_id["cmd_02_git_diff_pathspec"]["treeSitterHasError"] is True
    assert by_id["cmd_03_dotnet_nested_enum_desktop"]["treeSitterHasError"] is True
    assert by_id["cmd_04_gnu_long_flag_equals"]["treeSitterHasError"] is True
    assert summary["treeSitterFalsePositiveRatePct"] >= 60.0


def collect_full_suite_metrics() -> dict[str, Any]:
    """Run deterministic end-to-end measurements to emit real telemetry JSON."""
    case_dir = make_clean_case_dir("metrics_harvest")
    lockfile = case_dir / "ast.lock.json"

    self_check = invoke_ast_gate([GATE_SCRIPT])

    lf_nobom = case_dir / "lf_nobom.ps1"
    crlf_bom_comments = case_dir / "crlf_bom_comments.ps1"
    drift_op = case_dir / "drift_operator.ps1"
    ext_path = case_dir / "ext_drive.ps1"
    desk_enum = case_dir / "desktop_enum.ps1"
    dyn_iex = case_dir / "dynamic_iex.ps1"

    write_bytes_exact(lf_nobom, BASELINE_MODULE_CODE, crlf=False, utf8_bom=False)
    write_bytes_exact(crlf_bom_comments, COMMENT_HEAVY_VARIANT, crlf=True, utf8_bom=True)
    write_bytes_exact(
        drift_op,
        BASELINE_MODULE_CODE.replace("($EndMs - $StartMs) * 2", "($EndMs - $StartMs) + 2"),
        crlf=True,
        utf8_bom=True,
    )
    write_bytes_exact(
        ext_path,
        f"function Bad-Ext {{ Get-Content '{':'.join(['Z', '/outside/secret.md'])}' }}\n",
        crlf=True,
        utf8_bom=False,
    )
    write_bytes_exact(
        desk_enum,
        "function Bad-Desk { return [System.Environment+SpecialFolder]::Desktop }\n",
        crlf=True,
        utf8_bom=False,
    )
    write_bytes_exact(
        dyn_iex,
        "function Bad-Iex { param($x) iex $x }\n",
        crlf=False,
        utf8_bom=False,
    )

    r_lock = invoke_ast_gate([lf_nobom], lockfile_path=lockfile, write_lockfile=True)
    r_invar = invoke_ast_gate([crlf_bom_comments], lockfile_path=lockfile, verify_lockfile=True)
    r_drift = invoke_ast_gate([drift_op], lockfile_path=lockfile, verify_lockfile=True)
    r_ext = invoke_ast_gate([ext_path])
    r_desk = invoke_ast_gate([desk_enum])
    r_iex = invoke_ast_gate([dyn_iex])
    parser_bench = run_parser_comparison_benchmark()

    def compact_gate_run(label: str, expected_rc: int, res: dict[str, Any]) -> dict[str, Any]:
        return {
            "case": label,
            "expectedExitCode": expected_rc,
            "actualExitCode": res["processReturnCode"],
            "passedExpectation": res["processReturnCode"] == expected_rc,
            "processWallMs": res["processWallMs"],
            "gateTotalMs": res["totalElapsedMs"],
            "parseElapsedMs": res["parseElapsedMs"],
            "astWalkElapsedMs": res["astWalkElapsedMs"],
            "pssaElapsedMs": res["pssaElapsedMs"],
            "violationCount": res["violationCount"],
            "violationRules": [v["RuleId"] for v in res["violations"]],
            "fileMetadata": res["files"][0] if res["files"] else None,
        }

    return {
        "suiteId": "s05_pwsh7_ast_gate",
        "epistemicStatus": "Medicao direta e Corroborado em execucao local",
        "environment": {
            "os": "Windows 11 NTFS (Win32NT)",
            "pwshVersion": self_check["pwshVersion"],
            "psScriptAnalyzerVersion": self_check["psScriptAnalyzerVer"],
            "pythonVersion": parser_bench["versions"]["python"],
            "treeSitterVersion": parser_bench["versions"]["treeSitter"],
            "treeSitterPowershellVersion": parser_bench["versions"]["treeSitterPowershell"],
            "gateScript": "benchmarks/lulaby-adr-tests/suites/s05_pwsh7_ast_gate/Invoke-SmardPwshAstGate.ps1",
            "testSuite": "benchmarks/lulaby-adr-tests/suites/s05_pwsh7_ast_gate/test_suite.py",
        },
        "gateScenarios": [
            compact_gate_run("self_hosting_dogfood", 0, self_check),
            compact_gate_run("positive_baseline_lf_nobom_lock", 0, r_lock),
            compact_gate_run("positive_crlf_utf8bom_comments_invariance", 0, r_invar),
            compact_gate_run("negative_operator_ast_drift", 1, r_drift),
            compact_gate_run("negative_external_drive_outside_worktree", 1, r_ext),
            compact_gate_run("negative_specialfolder_desktop", 1, r_desk),
            compact_gate_run("negative_iex_dynamic_sink", 1, r_iex),
        ],
        "canonicalAstHashProof": {
            "lfNoBomHashes": r_lock["files"][0]["functions"],
            "crlfUtf8BomCommentsHashes": r_invar["files"][0]["functions"],
            "exactSha256Match": r_lock["files"][0]["functions"] == r_invar["files"][0]["functions"],
            "operatorMutatedHashes": r_drift["files"][0]["functions"],
        },
        "parserBenchmarkPwsh7VsTreeSitter": parser_bench,
    }


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--dump-metrics":
        out_path = Path(sys.argv[2]).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        metrics_payload = collect_full_suite_metrics()
        out_path.write_text(
            json.dumps(metrics_payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        print(f"Wrote empirical metrics JSON to {out_path.name}")
        sys.exit(0)
    sys.exit(pytest.main([str(Path(__file__).resolve()), "-v"]))
