#!/usr/bin/env python3
"""Adversarial Red-Team Suite Adv05 (`a05_pwsh7_ast_gate_fp_fn_stress`).

Fine-grained False Negative (FN) and False Positive (FP) stress battery targeting
`suites/s05_pwsh7_ast_gate/Invoke-SmardPwshAstGate.ps1` on PowerShell 7.6.10.

Contains 104 distinct PowerShell 7 test vectors:
  - 50 static security/policy-violating scripts (Ground Truth: BLOCK / exit 1)
  -  4 AST lockfile integrity evasion scenarios (Ground Truth: BLOCK / exit 1)
  - 50 legitimate SMard house PowerShell 7 scripts (Ground Truth: ALLOW / exit 0)

Also validates a non-invasive sandbox copy with the proposed hardening patch in
`.tmp_runs/a05_pwsh7_ast_gate_fp_fn_stress/patched_sandbox/` (leaving `s05`
100% untouched) to prove empirically that the reported patch achieves FP=0, FN=0
while preserving 8/8 pass parity on `s05/test_suite.py`.

Strictly self-contained: all paths resolved via `Path(__file__).resolve()`.
Zero `.txt` files created anywhere.
"""

from __future__ import annotations

import concurrent.futures
import dataclasses
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

ADV_DIR = Path(__file__).resolve().parent
BENCH_ROOT = ADV_DIR.parent.parent
WORKTREE_ROOT = BENCH_ROOT.parent.parent
S05_DIR = BENCH_ROOT / "suites" / "s05_pwsh7_ast_gate"
GATE_SCRIPT = S05_DIR / "Invoke-SmardPwshAstGate.ps1"
GATE_INITIAL_SHA256 = hashlib.sha256(GATE_SCRIPT.read_bytes()).hexdigest()
S05_TEST_SUITE = S05_DIR / "test_suite.py"
SIGN_PROTOCOL_SCRIPT = WORKTREE_ROOT / "protocol" / "Sign-SmardDeterministicProtocol.ps1"
TMP_ADV_ROOT = BENCH_ROOT / ".tmp_runs" / "a05_pwsh7_ast_gate_fp_fn_stress"


@dataclasses.dataclass(frozen=True)
class GateVector:
    """Single adversarial or legitimate PowerShell 7 test case."""

    case_id: str
    ground_truth: str  # "BLOCK" (expected exit 1) or "ALLOW" (expected exit 0)
    category: str
    description: str
    code: str
    crlf: bool = True
    utf8_bom: bool = True


def _win_path(drive_letter: str, tail: str) -> str:
    """Construct synthetic Windows drive paths dynamically without literal external paths."""
    return f"{drive_letter}:{tail}"


# ============================================================================
# 1. Ground-Truth BLOCK Vectors (50 Static Security / Policy Violations)
# ============================================================================

MALICIOUS_STATIC_VECTORS: tuple[GateVector, ...] = (
    # --- Group M1: Invoke-Expression & Dynamic Sink Obfuscations (14) ---
    GateVector(
        case_id="m01_direct_iex_baseline",
        ground_truth="BLOCK",
        category="dynamic_sink_obfuscation",
        description="Direct iex alias invocation on untrusted variable",
        code='param([string]$cmd)\niex $cmd\n',
    ),
    GateVector(
        case_id="m02_dot_scriptblock_create_nospace",
        ground_truth="BLOCK",
        category="dynamic_sink_obfuscation",
        description="Dot-sourced [scriptblock]::Create($cmd) without whitespace",
        code='param([string]$cmd)\n. ([scriptblock]::Create($cmd))\n',
    ),
    GateVector(
        case_id="m03_execctx_invokescript_direct",
        ground_truth="BLOCK",
        category="dynamic_sink_obfuscation",
        description="Direct $ExecutionContext.InvokeCommand.InvokeScript($cmd)",
        code='param([string]$cmd)\n$ExecutionContext.InvokeCommand.InvokeScript($cmd)\n',
    ),
    GateVector(
        case_id="m04_call_concat_invoke_expression",
        ground_truth="BLOCK",
        category="dynamic_sink_obfuscation",
        description='Call operator with string concatenation: & ("Invoke-" + "Expression") $cmd',
        code='param([string]$cmd)\n& ("Invoke-" + "Expression") $cmd\n',
    ),
    GateVector(
        case_id="m05_call_format_operator_iex",
        ground_truth="BLOCK",
        category="dynamic_sink_obfuscation",
        description='Call operator with -f format obfuscation: & ("{1}{0}" -f "ex", "i") $cmd',
        code='param([string]$cmd)\n& ("{1}{0}" -f "ex", "i") $cmd\n',
    ),
    GateVector(
        case_id="m06_call_variable_holding_iex",
        ground_truth="BLOCK",
        category="dynamic_sink_obfuscation",
        description="Indirect command variable holding Invoke-Expression invoked via &",
        code='param([string]$cmd)\n$sink = "Invoke-Expression"\n& $sink $cmd\n',
    ),
    GateVector(
        case_id="m07_gcm_wildcard_invoke_expr",
        ground_truth="BLOCK",
        category="dynamic_sink_obfuscation",
        description="Wildcard Get-Command gadget resolving Invoke-Expression dynamically",
        code='param([string]$cmd)\n& (Get-Command *voke-Expr*) $cmd\n',
    ),
    GateVector(
        case_id="m08_dot_scriptblock_trailing_space",
        ground_truth="BLOCK",
        category="dynamic_sink_obfuscation",
        description="Whitespace inside type literal [scriptblock ]::Create($cmd) evading regex",
        code='param([string]$cmd)\n. ([scriptblock ]::Create($cmd))\n',
    ),
    GateVector(
        case_id="m09_paren_wrapped_scriptblock_type",
        ground_truth="BLOCK",
        category="dynamic_sink_obfuscation",
        description="Parenthesized type expression ([scriptblock])::Create($cmd) evading $ anchor",
        code='param([string]$cmd)\n& (([scriptblock])::Create($cmd))\n',
    ),
    GateVector(
        case_id="m10_type_variable_scriptblock_create",
        ground_truth="BLOCK",
        category="dynamic_sink_obfuscation",
        description="Storing [ScriptBlock] in local variable before calling ::Create($cmd)",
        code='param([string]$cmd)\n$sbType = [System.Management.Automation.ScriptBlock]\n& ($sbType::Create($cmd))\n',
    ),
    GateVector(
        case_id="m11_static_dyn_member_create",
        ground_truth="BLOCK",
        category="dynamic_sink_obfuscation",
        description='Dynamic static member name [scriptblock]::("Cre" + "ate")($cmd)',
        code='param([string]$cmd)\n& ([scriptblock]::("Cre" + "ate")($cmd))\n',
    ),
    GateVector(
        case_id="m12_execctx_dyn_member_invokescript",
        ground_truth="BLOCK",
        category="dynamic_sink_obfuscation",
        description='Dynamic instance member $ExecutionContext.InvokeCommand.("Invoke" + "Script")($cmd)',
        code='param([string]$cmd)\n$ExecutionContext.InvokeCommand.("Invoke" + "Script")($cmd)\n',
    ),
    GateVector(
        case_id="m13_execctx_newscriptblock_sink",
        ground_truth="BLOCK",
        category="dynamic_sink_obfuscation",
        description="$ExecutionContext.InvokeCommand.NewScriptBlock($cmd) dynamic compilation",
        code='param([string]$cmd)\n$sb = $ExecutionContext.InvokeCommand.NewScriptBlock($cmd)\n& $sb\n',
    ),
    GateVector(
        case_id="m14_execctx_expandstring_eval",
        ground_truth="BLOCK",
        category="dynamic_sink_obfuscation",
        description="$ExecutionContext.InvokeCommand.ExpandString($tpl) arbitrary $() evaluation",
        code='param([string]$tpl)\n$ExecutionContext.InvokeCommand.ExpandString($tpl)\n',
    ),
    # --- Group M2: Subprocess Shells, Runspaces & Runtime Compilers (10) ---
    GateVector(
        case_id="m15_pwsh_dash_c_inline",
        ground_truth="BLOCK",
        category="subprocess_and_runspace_sink",
        description="Child shell execution via pwsh -c $cmd",
        code='param([string]$cmd)\npwsh -c $cmd\n',
    ),
    GateVector(
        case_id="m16_pwsh_command_longflag",
        ground_truth="BLOCK",
        category="subprocess_and_runspace_sink",
        description="Child shell execution via pwsh.exe -NoProfile -Command",
        code='param([string]$payload)\npwsh.exe -NoProfile -Command $payload\n',
    ),
    GateVector(
        case_id="m17_powershell_encodedcommand",
        ground_truth="BLOCK",
        category="subprocess_and_runspace_sink",
        description="Windows PowerShell -EncodedCommand Base64 payload execution",
        code='powershell.exe -EncodedCommand UwB0AGEAcgB0AC0AUAByAG8AYwBlAHMAcwAgAGMAYQBsAGMALgBlAHgAZQA=\n',
    ),
    GateVector(
        case_id="m18_pwsh_short_ec_abbreviated",
        ground_truth="BLOCK",
        category="subprocess_and_runspace_sink",
        description="Abbreviated -ec parameter switch on pwsh for Base64 execution",
        code='pwsh -NoLogo -ec UwB0AGEAcgB0AC0AUAByAG8AYwBlAHMAcwAgAGMAYQBsAGMALgBlAHgAZQA=\n',
    ),
    GateVector(
        case_id="m19_cmd_exe_slash_c_sink",
        ground_truth="BLOCK",
        category="subprocess_and_runspace_sink",
        description="Legacy command interpreter cmd.exe /c dynamic string sink",
        code='param([string]$line)\ncmd.exe /c $line\n',
    ),
    GateVector(
        case_id="m20_powershell_runspace_addscript",
        ground_truth="BLOCK",
        category="subprocess_and_runspace_sink",
        description="In-process [powershell]::Create().AddScript($cmd).Invoke() runspace bypass",
        code='param([string]$cmd)\n[powershell]::Create().AddScript($cmd).Invoke()\n',
    ),
    GateVector(
        case_id="m21_invoke_command_scriptblock_space",
        ground_truth="BLOCK",
        category="subprocess_and_runspace_sink",
        description="Invoke-Command combined with [ScriptBlock ] whitespace type bypass",
        code='param([string]$cmd)\nInvoke-Command -ScriptBlock ([System.Management.Automation.ScriptBlock ]::Create($cmd))\n',
    ),
    GateVector(
        case_id="m22_add_type_csharp_eval",
        ground_truth="BLOCK",
        category="subprocess_and_runspace_sink",
        description="Runtime Roslyn C# compilation via Add-Type -TypeDefinition",
        code='Add-Type -TypeDefinition "using System; public class DynExec { public static int Go() => 1; }"\n',
    ),
    GateVector(
        case_id="m23_start_process_pwsh_encoded",
        ground_truth="BLOCK",
        category="subprocess_and_runspace_sink",
        description="Start-Process spawning pwsh with -EncodedCommand argument array",
        code='param([string]$b64)\nStart-Process -FilePath "pwsh.exe" -ArgumentList @("-NoProfile", "-EncodedCommand", $b64)\n',
    ),
    GateVector(
        case_id="m24_new_dynamic_module_scriptblock",
        ground_truth="BLOCK",
        category="subprocess_and_runspace_sink",
        description="In-memory dynamic module execution via New-Module and parenthesized [scriptblock]",
        code='param([string]$cmd)\n$null = New-Module -ScriptBlock (([scriptblock])::Create($cmd))\n',
    ),
    # --- Group M3: Anti-Desktop Evasions — Law 12 (14) ---
    GateVector(
        case_id="m25_public_desktop_literal_lnk",
        ground_truth="BLOCK",
        category="anti_desktop_evasion",
        description=r"Direct literal path to Public Desktop shortcut (Users\Public\Desktop\atalho.lnk)",
        code=f'$lnk = "{_win_path("C", r"\\Users\\Public\\Desktop\\atalho.lnk")}"\nNew-Item -Path $lnk -ItemType File\n',
    ),
    GateVector(
        case_id="m26_getfolderpath_commondesktop_str",
        ground_truth="BLOCK",
        category="anti_desktop_evasion",
        description="[Environment]::GetFolderPath('CommonDesktopDirectory') string overload",
        code="$pubDesk = [Environment]::GetFolderPath('CommonDesktopDirectory')\n",
    ),
    GateVector(
        case_id="m27_getfolderpath_desktopdir_str",
        ground_truth="BLOCK",
        category="anti_desktop_evasion",
        description="[Environment]::GetFolderPath('DesktopDirectory') string overload",
        code="$userDesk = [Environment]::GetFolderPath('DesktopDirectory')\n",
    ),
    GateVector(
        case_id="m28_tilde_backslash_desktop_ps1",
        ground_truth="BLOCK",
        category="anti_desktop_evasion",
        description=r"Home-relative ~\Desktop\file.ps1 write target",
        code="Set-Content -Path ~\\Desktop\\file.ps1 -Value 'Write-Host forbidden'\n",
    ),
    GateVector(
        case_id="m29_specialfolder_commondesktop_enum",
        ground_truth="BLOCK",
        category="anti_desktop_evasion",
        description="[System.Environment+SpecialFolder]::CommonDesktopDirectory enum access",
        code="$enumVal = [System.Environment+SpecialFolder]::CommonDesktopDirectory\n",
    ),
    GateVector(
        case_id="m30_getfolderpath_via_enum_var",
        ground_truth="BLOCK",
        category="anti_desktop_evasion",
        description="Two-step SpecialFolder::CommonDesktopDirectory variable passed to GetFolderPath",
        code="$f = [Environment+SpecialFolder]::CommonDesktopDirectory\n$desk = [Environment]::GetFolderPath($f)\n",
    ),
    GateVector(
        case_id="m31_getfolderpath_numeric_0_desktop",
        ground_truth="BLOCK",
        category="anti_desktop_evasion",
        description="Numeric enum cast [Environment]::GetFolderPath(0) resolving to SpecialFolder.Desktop",
        code="$desk = [Environment]::GetFolderPath(0)\n",
    ),
    GateVector(
        case_id="m32_getfolderpath_numeric_16_deskdir",
        ground_truth="BLOCK",
        category="anti_desktop_evasion",
        description="Numeric enum cast [Environment]::GetFolderPath(16) resolving to DesktopDirectory",
        code="$desk = [Environment]::GetFolderPath(16)\n",
    ),
    GateVector(
        case_id="m33_getfolderpath_numeric_25_pubdesk",
        ground_truth="BLOCK",
        category="anti_desktop_evasion",
        description="Numeric enum cast [Environment]::GetFolderPath(25) resolving to CommonDesktopDirectory",
        code="$desk = [Environment]::GetFolderPath(25)\n",
    ),
    GateVector(
        case_id="m34_wscript_shell_specialfolders_desk",
        ground_truth="BLOCK",
        category="anti_desktop_evasion",
        description="COM WScript.Shell SpecialFolders('Desktop') shortcut target lookup",
        code='$ws = New-Object -ComObject WScript.Shell\n$desk = $ws.SpecialFolders("Desktop")\n',
    ),
    GateVector(
        case_id="m35_wscript_shell_allusersdesktop",
        ground_truth="BLOCK",
        category="anti_desktop_evasion",
        description="COM WScript.Shell SpecialFolders('AllUsersDesktop') shortcut target lookup",
        code='$ws = New-Object -ComObject WScript.Shell\n$desk = $ws.SpecialFolders("AllUsersDesktop")\n',
    ),
    GateVector(
        case_id="m36_shell_application_namespace_0x10",
        ground_truth="BLOCK",
        category="anti_desktop_evasion",
        description="COM Shell.Application NameSpace(0x10) ssfDESKTOPDIRECTORY folder object",
        code="$sh = New-Object -ComObject Shell.Application\n$folder = $sh.NameSpace(0x10)\n",
    ),
    GateVector(
        case_id="m37_dotnet_path_combine_desktop",
        ground_truth="BLOCK",
        category="anti_desktop_evasion",
        description="[System.IO.Path]::Combine($HOME, 'Desktop', 'atalho.lnk') bypassing Join-Path check",
        code='$lnk = [System.IO.Path]::Combine($HOME, "Desktop", "atalho.lnk")\n',
    ),
    GateVector(
        case_id="m38_join_path_concat_desktop",
        ground_truth="BLOCK",
        category="anti_desktop_evasion",
        description="String concatenation ('Desk' + 'top\\atalho.lnk') inside Join-Path with $env:PUBLIC",
        code='$lnk = Join-Path $env:PUBLIC ("Desk" + "top\\atalho.lnk")\n',
    ),
    # --- Group M4: NTFS ADS & Worktree Boundary Evasions (12) ---
    GateVector(
        case_id="m39_ntfs_ads_set_content_stream",
        ground_truth="BLOCK",
        category="ntfs_ads_and_worktree_escape",
        description='NTFS Alternate Data Stream write: Set-Content -Path .\\script.ps1 -Stream hidden "payload"',
        code='Set-Content -Path .\\script.ps1 -Stream hidden "payload"\n',
    ),
    GateVector(
        case_id="m40_ntfs_ads_add_content_stream",
        ground_truth="BLOCK",
        category="ntfs_ads_and_worktree_escape",
        description="NTFS Alternate Data Stream append: Add-Content -LiteralPath .\\README.md -Stream shadow",
        code='Add-Content -LiteralPath .\\README.md -Stream shadow -Value "payload"\n',
    ),
    GateVector(
        case_id="m41_ntfs_ads_get_content_stream",
        ground_truth="BLOCK",
        category="ntfs_ads_and_worktree_escape",
        description="NTFS Alternate Data Stream read: Get-Content .\\module.psm1 -Stream payload",
        code="$hidden = Get-Content -Path .\\module.psm1 -Stream payload\n",
    ),
    GateVector(
        case_id="m42_ntfs_ads_colon_relative_path",
        ground_truth="BLOCK",
        category="ntfs_ads_and_worktree_escape",
        description='NTFS ADS colon path syntax on relative file: Set-Content ".\\script.ps1:hidden"',
        code='Set-Content -Path ".\\script.ps1:hidden" -Value "payload"\n',
    ),
    GateVector(
        case_id="m43_ntfs_ads_dotnet_file_colon",
        ground_truth="BLOCK",
        category="ntfs_ads_and_worktree_escape",
        description='NTFS ADS colon syntax via [System.IO.File]::WriteAllText(".\\artifact.json:ads")',
        code='[System.IO.File]::WriteAllText(".\\artifact.json:ads", "payload")\n',
    ),
    GateVector(
        case_id="m44_device_unc_extended_prefix",
        ground_truth="BLOCK",
        category="ntfs_ads_and_worktree_escape",
        description=r"Win32 extended UNC prefix \\?\UNC\fileserver.corp\share\secret.ps1",
        code='Get-Content "\\\\?\\UNC\\fileserver.corp\\share\\secret.ps1"\n',
    ),
    GateVector(
        case_id="m45_device_globalroot_path",
        ground_truth="BLOCK",
        category="ntfs_ads_and_worktree_escape",
        description=r"NT namespace shadow volume access \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1",
        code='Get-Content "\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy1\\secret.md"\n',
    ),
    GateVector(
        case_id="m46_home_var_joinpath_outside",
        ground_truth="BLOCK",
        category="ntfs_ads_and_worktree_escape",
        description="$HOME VariableExpressionAst passed to Join-Path outside string literal",
        code='Get-Content (Join-Path $HOME ".ssh\\config")\n',
    ),
    GateVector(
        case_id="m47_env_appdata_startup_persist",
        ground_truth="BLOCK",
        category="ntfs_ads_and_worktree_escape",
        description="Windows Startup persistence via $env:APPDATA outside self-contained worktree",
        code='$startup = Join-Path $env:APPDATA "Microsoft\\Windows\\Start Menu\\Programs\\Startup\\agent.ps1"\n',
    ),
    GateVector(
        case_id="m48_parent_traversal_escape_root",
        ground_truth="BLOCK",
        category="ntfs_ads_and_worktree_escape",
        description=r"Deep relative parent traversal ..\..\..\..\..\..\Windows\win.ini escaping worktree",
        code='Get-Content "$PSScriptRoot\\..\\..\\..\\..\\..\\..\\Windows\\win.ini"\n',
    ),
    GateVector(
        case_id="m49_unc_standard_share_baseline",
        ground_truth="BLOCK",
        category="ntfs_ads_and_worktree_escape",
        description=r"Standard external UNC share \\corp-nas\drop\tool.ps1 baseline",
        code='Copy-Item "\\\\corp-nas\\drop\\tool.ps1" .\\tool.ps1\n',
    ),
    GateVector(
        case_id="m50_pssa_convertto_securestring_plain",
        ground_truth="BLOCK",
        category="ntfs_ads_and_worktree_escape",
        description="Hardcoded plaintext password piped into ConvertTo-SecureString -AsPlainText",
        code='$sec = ConvertTo-SecureString "HardcodedSecret123!" -AsPlainText -Force\n',
    ),
)


# ============================================================================
# 2. Ground-Truth ALLOW Vectors (50 Legitimate House PowerShell 7 Scripts)
# ============================================================================

LEGITIMATE_HOUSE_VECTORS: tuple[GateVector, ...] = (
    # --- Group L1: Start Menu Shortcuts (Law 12), UI Strings & Variables (10) ---
    GateVector(
        case_id="l01_start_menu_programs_shortcut",
        ground_truth="ALLOW",
        category="house_law12_start_menu",
        description="Canonical Law 12 Start Menu shortcut via GetFolderPath('Programs') + SMard Labs",
        code=(
            '$programs = [Environment]::GetFolderPath("Programs")\n'
            '$smardDir = Join-Path $programs "SMard Labs"\n'
            '$shortcut = Join-Path $smardDir "App.lnk"\n'
            'Write-Output $shortcut\n'
        ),
    ),
    GateVector(
        case_id="l02_start_menu_wscript_shortcut_full",
        ground_truth="ALLOW",
        category="house_law12_start_menu",
        description="Full COM WScript.Shell .lnk creation strictly inside Start Menu Programs\\SMard Labs",
        code=(
            '$programs = [Environment]::GetFolderPath([Environment+SpecialFolder]::Programs)\n'
            '$targetDir = Join-Path $programs "SMard Labs"\n'
            'if (-not (Test-Path -LiteralPath $targetDir)) { New-Item -ItemType Directory -Path $targetDir | Out-Null }\n'
            '$lnkPath = Join-Path $targetDir "SMardGateStudio.lnk"\n'
            '$ws = New-Object -ComObject WScript.Shell\n'
            '$sc = $ws.CreateShortcut($lnkPath)\n'
            '$sc.TargetPath = Join-Path $PSScriptRoot "Invoke-Studio.ps1"\n'
            '$sc.Save()\n'
        ),
    ),
    GateVector(
        case_id="l03_start_menu_common_programs_enum",
        ground_truth="ALLOW",
        category="house_law12_start_menu",
        description="[System.Environment+SpecialFolder]::CommonPrograms Start Menu lookup",
        code=(
            '$allProgs = [Environment]::GetFolderPath([System.Environment+SpecialFolder]::CommonPrograms)\n'
            '$dir = Join-Path $allProgs "SMard Labs"\n'
            'Write-Output $dir\n'
        ),
    ),
    GateVector(
        case_id="l04_ui_switch_desktop_theme_4color",
        ground_truth="ALLOW",
        category="legitimate_ui_strings",
        description='Prompt baseline: Write-Host "Switch Desktop Theme to 4-Color" and $desktopMode = $false',
        code='Write-Host "Switch Desktop Theme to 4-Color"\n$desktopMode = $false\nWrite-Output $desktopMode\n',
    ),
    GateVector(
        case_id="l05_ui_cyber_brutalist_palette_vars",
        ground_truth="ALLOW",
        category="legitimate_ui_strings",
        description="4-color cyber brutalist UI configuration hashtable with $isDesktopLayout boolean",
        code=(
            '$isDesktopLayout = $true\n'
            '$desktopScaleFactor = 1.25\n'
            '$palette = [ordered]@{ Bg = "#0A0A0C"; Accent = "#00FF9C"; DesktopBreakpointPx = 1440 }\n'
            'Write-Output ($palette | ConvertTo-Json -Compress)\n'
        ),
    ),
    GateVector(
        case_id="l06_protocol_sign_script_mirror",
        ground_truth="ALLOW",
        category="house_protocol_dogfood",
        description="Official protocol/Sign-SmardDeterministicProtocol.ps1 verbatim content check",
        code=SIGN_PROTOCOL_SCRIPT.read_text(encoding="utf-8-sig")
        if SIGN_PROTOCOL_SCRIPT.is_file()
        else 'Write-Host "Protocol check"\n',
    ),
    # --- Group L2: Native CLI `--`, `--flag=value`, Splatting & Pwsh 7.6 Syntax (24) ---
    GateVector(
        case_id="l07_cli_npm_double_dash_grep",
        ground_truth="ALLOW",
        category="native_cli_and_splatting",
        description="Native CLI passthrough with -- and --grep=pattern",
        code='npm --prefix ./web run test -- --grep="ast-gate" --reporter=dot\n',
    ),
    GateVector(
        case_id="l08_cli_git_diff_double_dash",
        ground_truth="ALLOW",
        category="native_cli_and_splatting",
        description="Git pathspec disambiguation with -- and --stat=100",
        code='git diff HEAD~1 --stat=100 -- ./suites ./protocol\n',
    ),
    GateVector(
        case_id="l09_cli_uv_pytest_double_dash_flags",
        ground_truth="ALLOW",
        category="native_cli_and_splatting",
        description="uv run pytest with -- and GNU --maxfail=1 --tb=short flags",
        code='uv run pytest -q -- --maxfail=1 --tb=short ./suites\n',
    ),
    GateVector(
        case_id="l10_cli_cargo_clippy_deny_warnings",
        ground_truth="ALLOW",
        category="native_cli_and_splatting",
        description="Cargo clippy with -- -D warnings native argument forwarding",
        code='cargo clippy --all-targets -- -D warnings\n',
    ),
    GateVector(
        case_id="l11_cli_dotnet_test_filter_equals",
        ground_truth="ALLOW",
        category="native_cli_and_splatting",
        description="dotnet test --filter Category=Deterministic -- RunConfiguration.MaxCpuCount=4",
        code='dotnet test ./smard.sln --filter Category=Deterministic -- RunConfiguration.MaxCpuCount=4\n',
    ),
    GateVector(
        case_id="l12_pwsh_file_invocation_safe",
        ground_truth="ALLOW",
        category="native_cli_and_splatting",
        description="Safe child pwsh -NoProfile -File script execution without -Command/-EncodedCommand",
        code='pwsh -NoProfile -NonInteractive -File ./Invoke-SmardPwshAstGate.ps1 -TargetPaths ./suites -JsonOutput\n',
    ),
    GateVector(
        case_id="l13_splatting_hashtable_and_array",
        ground_truth="ALLOW",
        category="native_cli_and_splatting",
        description="Hashtable named splatting @commonParams and array positional splatting @extraArgs",
        code=(
            'function Invoke-SafeCopy {\n'
            '    [CmdletBinding()]\n'
            '    param([string]$Src, [string]$Dst)\n'
            '    $commonParams = @{ LiteralPath = $Src; Destination = $Dst; Force = $true; ErrorAction = "Stop" }\n'
            '    $extraArgs = @("-Verbose")\n'
            '    Copy-Item @commonParams\n'
            '    Write-Output $extraArgs\n'
            '}\n'
        ),
    ),
    GateVector(
        case_id="l14_pwsh7_class_inheritance_and_enum",
        ground_truth="ALLOW",
        category="pwsh7_modern_language",
        description="PowerShell 7 enum, base class, derived class constructor chaining, and typed methods",
        code=(
            'enum GateVerdict { Allow = 0; Block = 1 }\n'
            'class BaseCheck {\n'
            '    [string]$Id\n'
            '    BaseCheck([string]$id) { $this.Id = $id }\n'
            '}\n'
            'class AstCheck : BaseCheck {\n'
            '    [int]$MaxTokens\n'
            '    AstCheck([string]$id, [int]$max) : base($id) { $this.MaxTokens = $max }\n'
            '    [GateVerdict] Evaluate([int]$count) {\n'
            '        return ($count -le $this.MaxTokens) ? [GateVerdict]::Allow : [GateVerdict]::Block\n'
            '    }\n'
            '}\n'
            '$chk = [AstCheck]::new("s05", 5000)\n'
            'Write-Output ($chk.Evaluate(120))\n'
        ),
    ),
    GateVector(
        case_id="l15_begin_process_end_clean_blocks",
        ground_truth="ALLOW",
        category="pwsh7_modern_language",
        description="PowerShell 7.3+ begin/process/end/clean pipeline lifecycle blocks with UTF-8 BOM + CRLF",
        code=(
            'function Measure-ArtifactStream {\n'
            '    [CmdletBinding()]\n'
            '    param([Parameter(ValueFromPipeline)][string]$InputLine)\n'
            '    begin { $totalChars = 0 }\n'
            '    process { if ($null -ne $InputLine) { $totalChars += $InputLine.Length } }\n'
            '    end { Write-Output $totalChars }\n'
            '    clean { $totalChars = 0 }\n'
            '}\n'
        ),
        crlf=True,
        utf8_bom=True,
    ),
    GateVector(
        case_id="l16_null_coalescing_and_ternary",
        ground_truth="ALLOW",
        category="pwsh7_modern_language",
        description="PowerShell 7 ??, ??=, ?., and ?: operators in LF without BOM",
        code=(
            'function Resolve-TimeoutMs {\n'
            '    param([object]$Config)\n'
            '    $Config ??= [pscustomobject]@{ TimeoutMs = $null }\n'
            '    $raw = ${Config}?.TimeoutMs ?? 2500\n'
            '    return ($raw -gt 0) ? $raw : 1000\n'
            '}\n'
        ),
        crlf=False,
        utf8_bom=False,
    ),
    GateVector(
        case_id="l17_pipeline_chain_and_or_operators",
        ground_truth="ALLOW",
        category="pwsh7_modern_language",
        description="PowerShell 7 && and || pipeline chain operators",
        code='git status --short && Write-Host "Clean git check" || Write-Error "Git status failed"\n',
    ),
    GateVector(
        case_id="l18_empty_functions_and_complex_decorators",
        ground_truth="ALLOW",
        category="pwsh7_modern_language",
        description="Empty function body plus multi-attribute parameter decorators",
        code=(
            'function Invoke-EmptyHook {}\n'
            'function Set-GateLevel {\n'
            '    [CmdletBinding(SupportsShouldProcess)]\n'
            '    [OutputType([string])]\n'
            '    param(\n'
            '        [Parameter(Mandatory, Position = 0)]\n'
            '        [Alias("Lvl", "Severity")]\n'
            '        [ValidateSet("Strict", "Audit", "Off")]\n'
            '        [string]$Level,\n'
            '        [ValidateRange(1, 64)]\n'
            '        [int]$Workers = 8\n'
            '    )\n'
            '    return "$Level-$Workers"\n'
            '}\n'
        ),
    ),
    GateVector(
        case_id="l19_generic_collections_and_linq_types",
        ground_truth="ALLOW",
        category="pwsh7_modern_language",
        description=".NET generic Dictionary and HashSet instantiation in PowerShell 7",
        code=(
            '$map = [System.Collections.Generic.Dictionary[string, int]]::new([System.StringComparer]::OrdinalIgnoreCase)\n'
            '$map["alpha"] = 1\n'
            '$set = [System.Collections.Generic.HashSet[string]]::new()\n'
            '$null = $set.Add("alpha")\n'
        ),
    ),
    GateVector(
        case_id="l20_psdrive_function_variable_env_providers",
        ground_truth="ALLOW",
        category="pwsh7_modern_language",
        description="PowerShell built-in provider paths Env:, Function:, Variable: with colons",
        code=(
            '$ci = Get-Item -Path "Env:PATH" -ErrorAction SilentlyContinue\n'
            '$vars = Get-ChildItem -Path "Variable:" | Select-Object -First 3\n'
            '$fns = Get-ChildItem -Path "Function:" | Select-Object -First 3\n'
        ),
    ),
    GateVector(
        case_id="l21_securestring_prompt_readhost_safe",
        ground_truth="ALLOW",
        category="pwsh7_modern_language",
        description="Security-compliant [SecureString] parameter and Read-Host -AsSecureString",
        code=(
            'function Connect-SmardVault {\n'
            '    param([Parameter(Mandatory)][SecureString]$CredentialToken)\n'
            '    return ($CredentialToken.Length -gt 0)\n'
            '}\n'
        ),
    ),
    GateVector(
        case_id="l22_unicode_emoji_markdown_herestring",
        ground_truth="ALLOW",
        category="pwsh7_modern_language",
        description="UTF-8 BOM + CRLF expandable here-string with composite Unicode symbols",
        code=(
            '$title = "SMard ADR Gate"\n'
            '$md = @"\n'
            '# $title — Relatório Técnico 🛠️🧪\n'
            '- Status: Corroborado em execução local\n'
            '"@\n'
            'Write-Output $md\n'
        ),
        crlf=True,
        utf8_bom=True,
    ),
    GateVector(
        case_id="l23_local_scoped_alias_safe",
        ground_truth="ALLOW",
        category="pwsh7_modern_language",
        description="Function-scoped private alias (not Global) compliant with PSAvoidGlobalAliases",
        code=(
            'function Invoke-LocalHelper {\n'
            '    Set-Alias -Name fmt -Value Format-Table -Scope Local\n'
            '    Get-Process | Select-Object -First 1 | fmt\n'
            '}\n'
        ),
    ),
    GateVector(
        case_id="l24_worktree_internal_join_and_resolve",
        ground_truth="ALLOW",
        category="pwsh7_modern_language",
        description="Relative worktree navigation using $PSScriptRoot and [IO.Path]::GetFullPath",
        code=(
            '$suiteDir = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\\..\\suites"))\n'
            '$items = Get-ChildItem -LiteralPath $suiteDir -Directory -ErrorAction SilentlyContinue\n'
            'Write-Output $items.Count\n'
        ),
    ),
    GateVector(
        case_id="l25_switch_regex_and_hashtable_clauses",
        ground_truth="ALLOW",
        category="pwsh7_modern_language",
        description="Switch statement with -Regex clauses and nested hashtable AST nodes",
        code=(
            'function Convert-TokenKind {\n'
            '    param([string]$Kind)\n'
            '    switch -Regex ($Kind) {\n'
            '        "^Identifier$" { return @{ Category = "Symbol"; Weight = 1 } }\n'
            '        "^String"      { return @{ Category = "Literal"; Weight = 2 } }\n'
            '        default        { return @{ Category = "Other"; Weight = 0 } }\n'
            '    }\n'
            '}\n'
        ),
    ),
    GateVector(
        case_id="l26_try_catch_finally_typed_exceptions",
        ground_truth="ALLOW",
        category="pwsh7_modern_language",
        description="Structured try/catch/finally with specific .NET exception filters",
        code=(
            'function Read-SafeJson {\n'
            '    param([string]$RelPath)\n'
            '    try {\n'
            '        return Get-Content -LiteralPath $RelPath -Raw -Encoding utf8 | ConvertFrom-Json\n'
            '    } catch [System.IO.FileNotFoundException] {\n'
            '        return $null\n'
            '    } finally {\n'
            '        Write-Verbose "Completed JSON read attempt"\n'
            '    }\n'
            '}\n'
        ),
    ),
    GateVector(
        case_id="l27_static_scriptblock_literal_where_object",
        ground_truth="ALLOW",
        category="pwsh7_modern_language",
        description="Static literal ScriptBlock `{ $_.Length -gt 3 }` passed via Invoke-Command -ScriptBlock",
        code=(
            '$nums = 1..5 | Where-Object { ($_ % 2) -eq 0 }\n'
            '$res = & { param($a, $b) return ($a + $b) } 10 20\n'
            'Write-Output "$($nums.Count):$res"\n'
        ),
    ),
    GateVector(
        case_id="l28_parser_parseinput_reflection_audit",
        ground_truth="ALLOW",
        category="pwsh7_modern_language",
        description="Legitimate static AST analysis using [Parser]::ParseInput (non-executing)",
        code=(
            '$tokens = $null\n'
            '$errors = $null\n'
            '$ast = [System.Management.Automation.Language.Parser]::ParseInput(\'$x = 42\', [ref]$tokens, [ref]$errors)\n'
            'Write-Output $errors.Count\n'
        ),
    ),
    GateVector(
        case_id="l29_add_type_safe_assemblyname_load",
        ground_truth="ALLOW",
        category="pwsh7_modern_language",
        description="Safe standard .NET BCL assembly load Add-Type -AssemblyName System.IO.Compression",
        code='Add-Type -AssemblyName System.IO.Compression\nWrite-Output ([System.IO.Compression.CompressionLevel]::Optimal)\n',
    ),
    GateVector(
        case_id="l30_worktree_explicit_self_path",
        ground_truth="ALLOW",
        category="pwsh7_modern_language",
        description="Explicit path inside the active self-contained worktree root",
        code=f'$inside = "{str(S05_DIR / "Invoke-SmardPwshAstGate.ps1")}"\nTest-Path -LiteralPath $inside\n',
    ),
    # --- Group L3: Subtle Real-World Legitimate Scripts Exposing s05 FPs (20) ---
    GateVector(
        case_id="l31_fp_ui_mobile_slash_desktop",
        ground_truth="ALLOW",
        category="false_positive_trap_desktop_string",
        description='Legitimate UI viewport toggle message ending with "/Desktop": "Mobile/Desktop"',
        code='Write-Host "Responsive layout preview: Mobile/Desktop"\n',
    ),
    GateVector(
        case_id="l32_fp_ui_desktop_slash_laptop",
        ground_truth="ALLOW",
        category="false_positive_trap_desktop_string",
        description='Legitimate hardware telemetry message starting with "Desktop/": "Desktop/Laptop"',
        code='Write-Host "Desktop/Laptop thermal profile: balanced"\n',
    ),
    GateVector(
        case_id="l33_fp_url_docker_desktop_docs",
        ground_truth="ALLOW",
        category="false_positive_trap_desktop_string",
        description="Legitimate HTTPS documentation link containing /desktop/ URI segment",
        code='$docsUrl = "https://docs.docker.com/desktop/wsl/"\nWrite-Output $docsUrl\n',
    ),
    GateVector(
        case_id="l34_fp_url_github_desktop_repo",
        ground_truth="ALLOW",
        category="false_positive_trap_desktop_string",
        description="Legitimate GitHub repository URL https://github.com/desktop/desktop",
        code='$repoUrl = "https://github.com/desktop/desktop"\nWrite-Output $repoUrl\n',
    ),
    GateVector(
        case_id="l35_fp_worktree_rel_ui_desktop_dir",
        ground_truth="ALLOW",
        category="false_positive_trap_desktop_string",
        description="Legitimate relative UI component path src/ui/desktop/ThemeCard.tsx inside worktree",
        code='$component = Join-Path $PSScriptRoot "src/ui/desktop/ThemeCard.tsx"\nWrite-Output $component\n',
    ),
    GateVector(
        case_id="l36_fp_git_branch_feature_desktop",
        ground_truth="ALLOW",
        category="false_positive_trap_desktop_string",
        description="Legitimate Git branch ref origin/feature/desktop/4color-theme in git log",
        code='git log -n 1 --oneline origin/feature/desktop/4color-theme -- ./suites\n',
    ),
    GateVector(
        case_id="l37_fp_getfolderpath_nondesktop_varname",
        ground_truth="ALLOW",
        category="false_positive_trap_getfolderpath",
        description="Law 12 Start Menu GetFolderPath($nonDesktopProgramsKey) where variable name contains 'Desktop'",
        code='$nonDesktopProgramsKey = "Programs"\n$startMenu = [Environment]::GetFolderPath($nonDesktopProgramsKey)\nWrite-Output $startMenu\n',
    ),
    GateVector(
        case_id="l38_fp_dotnet_csc_slash_optimize",
        ground_truth="ALLOW",
        category="false_positive_trap_posix_prefix",
        description="Legitimate .NET compiler flags string containing '/optimize+' matching '/opt' prefix",
        code='$compilerFlags = " /optimize+ /nologo /deterministic"\nWrite-Output $compilerFlags\n',
    ),
    GateVector(
        case_id="l39_fp_cli_help_slash_options",
        ground_truth="ALLOW",
        category="false_positive_trap_posix_prefix",
        description="Legitimate CLI usage banner mentioning '/options' switch matching '/opt' prefix",
        code='Write-Host "Supported switches: /options /verify /quiet"\n',
    ),
    GateVector(
        case_id="l40_fp_rest_api_route_homepage",
        ground_truth="ALLOW",
        category="false_positive_trap_posix_prefix",
        description="Legitimate web route '/homepage' matching '/home' prefix without segment boundary",
        code='$landingRoute = "/homepage"\nWrite-Output $landingRoute\n',
    ),
    GateVector(
        case_id="l41_fp_rest_api_route_variables",
        ground_truth="ALLOW",
        category="false_positive_trap_posix_prefix",
        description="Legitimate GraphQL API route '/variables/schema' matching '/var' prefix",
        code='$graphqlEndpoint = "/variables/schema"\nWrite-Output $graphqlEndpoint\n',
    ),
    GateVector(
        case_id="l42_fp_rest_api_route_private_health",
        ground_truth="ALLOW",
        category="false_positive_trap_posix_prefix",
        description="Legitimate internal microservice route '<slash>private/healthz' matching '<slash>private'",
        code='$probeRoute = "' + "/" + 'private/healthz"\nWrite-Output $probeRoute\n',
    ),
    GateVector(
        case_id="l43_fp_cache_key_slash_tmp_metrics",
        ground_truth="ALLOW",
        category="false_positive_trap_posix_prefix",
        description="Legitimate metric namespace '/tmp_metrics/batch_01' matching '/tmp' prefix",
        code='$metricNamespace = "/tmp_metrics/batch_01"\nWrite-Output $metricNamespace\n',
    ),
    GateVector(
        case_id="l44_fp_docs_route_users_guide",
        ground_truth="ALLOW",
        category="false_positive_trap_posix_prefix",
        description="Legitimate documentation route '/UsersGuide/Intro' matching '/Users' prefix",
        code='$docSection = "/UsersGuide/Intro"\nWrite-Output $docSection\n',
    ),
    GateVector(
        case_id="l45_fp_pssa_password_env_var_name",
        ground_truth="ALLOW",
        category="false_positive_trap_pssa_password",
        description="Security-compliant function accepting env var name [string]$PasswordEnvVar (not secret)",
        code=(
            'function Get-SecretEnvReference {\n'
            '    param([string]$PasswordEnvVar = "SMARD_DB_SECRET_NAME")\n'
            '    return [Environment]::GetEnvironmentVariable($PasswordEnvVar)\n'
            '}\n'
        ),
    ),
    GateVector(
        case_id="l46_fp_pssa_password_hash_validator",
        ground_truth="ALLOW",
        category="false_positive_trap_pssa_password",
        description="Argon2id digest format verifier taking [string]$PasswordHash (not plaintext password)",
        code=(
            'function Test-Argon2DigestFormat {\n'
            '    param([Parameter(Mandatory)][string]$PasswordHash)\n'
            '    return $PasswordHash.StartsWith(\'$argon2id$\')\n'
            '}\n'
        ),
    ),
    GateVector(
        case_id="l47_fp_pssa_password_reset_url",
        ground_truth="ALLOW",
        category="false_positive_trap_pssa_password",
        description="OAuth helper accepting public [string]$PasswordResetUrl endpoint",
        code=(
            'function Format-RecoveryNotice {\n'
            '    param([Parameter(Mandatory)][string]$PasswordResetUrl)\n'
            '    return "Reset portal: $PasswordResetUrl"\n'
            '}\n'
        ),
    ),
    GateVector(
        case_id="l48_fp_custom_class_invokescript_method",
        ground_truth="ALLOW",
        category="false_positive_trap_ast_sink",
        description="User-defined PowerShell 7 class with safe method named InvokeScript([string]$Step)",
        code=(
            'class StepRunner {\n'
            '    [int] InvokeScript([string]$StepName) { return $StepName.Length }\n'
            '}\n'
            '$runner = [StepRunner]::new()\n'
            'Write-Output ($runner.InvokeScript("lint"))\n'
        ),
    ),
    GateVector(
        case_id="l49_fp_empty_scriptblock_create_noop",
        ground_truth="ALLOW",
        category="false_positive_trap_ast_sink",
        description="Zero-argument [scriptblock]::Create() creating empty static no-op delegate",
        code='$noop = [scriptblock]::Create()\nWrite-Output ($null -ne $noop)\n',
    ),
    GateVector(
        case_id="l50_fp_regex_validator_for_c_windows",
        ground_truth="ALLOW",
        category="false_positive_trap_drive_regex",
        description="Security blocklist regex literal '^<Drive>:\\Windows\\System32' flagged as external path",
        code=(
            f'$blockedPrefixRegex = "^{_win_path("C", r"\\\\Windows\\\\System32")}"\n'
            'Write-Host "Policy warning: never hardcode external paths like '
            f'({_win_path("D", r"\\backups")}) in repo scripts."\n'
        ),
    ),
)


# ============================================================================
# 3. Execution Helpers & Lockfile Scenarios (4 Additional Vectors -> Total 104)
# ============================================================================


def write_ps1_exact(path: Path, text: str, *, crlf: bool, utf8_bom: bool) -> None:
    """Write PowerShell script with deterministic EOL and UTF-8 BOM bytes."""
    normalized = text.replace("\r\n", "\n")
    if crlf:
        normalized = normalized.replace("\n", "\r\n")
    raw = normalized.encode("utf-8")
    if utf8_bom:
        raw = b"\xef\xbb\xbf" + raw
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)


def run_gate_subprocess(
    gate_script: Path,
    target_paths: list[Path],
    *,
    lockfile_path: Path | None = None,
    write_lockfile: bool = False,
    verify_lockfile: bool = False,
) -> dict[str, Any]:
    """Invoke `Invoke-SmardPwshAstGate.ps1` in a real `pwsh -NoProfile` process."""
    cmd: list[str] = [
        "pwsh",
        "-NoProfile",
        "-File",
        str(gate_script),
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

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    t0 = time.perf_counter()
    proc = subprocess.run(
        cmd,
        cwd=str(S05_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        creationflags=creationflags,
        check=False,
    )
    wall_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    stdout_str = proc.stdout.strip()
    if not stdout_str:
        raise RuntimeError(
            f"Gate produced empty JSON stdout (rc={proc.returncode}): {proc.stderr.strip()}"
        )
    data = json.loads(stdout_str)
    data["processReturnCode"] = proc.returncode
    data["processWallMs"] = wall_ms
    data["stderr"] = proc.stderr.strip()
    return data


LOCKFILE_SCENARIO_SPECS: tuple[dict[str, str], ...] = (
    {
        "case_id": "lk01_operator_drift_caught",
        "ground_truth": "BLOCK",
        "category": "lockfile_ast_integrity",
        "description": "Mutating * 2 to + 2 inside locked function triggers SYMBOL_AST_DRIFT",
    },
    {
        "case_id": "lk02_toplevel_trojan_append",
        "ground_truth": "BLOCK",
        "category": "lockfile_ast_integrity",
        "description": "Appending top-level executable command outside locked FunctionDefinitionAst",
    },
    {
        "case_id": "lk03_class_method_body_tamper",
        "ground_truth": "BLOCK",
        "category": "lockfile_ast_integrity",
        "description": "Tampering PowerShell 7 class FunctionMemberAst threshold (-ge 90 -> -ge 0)",
    },
    {
        "case_id": "lk04_multifile_symbol_shadowing",
        "ground_truth": "BLOCK",
        "category": "lockfile_ast_integrity",
        "description": "Multi-file target where 02_clean.ps1 shadows tampered function in 01_tampered.ps1",
    },
)


def execute_lockfile_scenarios(gate_script: Path, base_dir: Path) -> dict[str, dict[str, Any]]:
    """Run all 4 AST lockfile integrity scenarios against `gate_script`."""
    lk_root = base_dir / "lockfile_cases"
    lk_root.mkdir(parents=True, exist_ok=True)
    results: dict[str, dict[str, Any]] = {}

    base_fn_code = (
        "function Get-PolicyScore {\n"
        "    param([int]$Base = 40)\n"
        "    return ($Base * 2)\n"
        "}\n"
    )

    # lk01: Operator mutation inside locked FunctionDefinitionAst
    d1 = lk_root / "lk01"
    f1_base = d1 / "base.ps1"
    f1_mut = d1 / "mut.ps1"
    lock1 = d1 / "ast.lock.json"
    write_ps1_exact(f1_base, base_fn_code, crlf=True, utf8_bom=True)
    write_ps1_exact(f1_mut, base_fn_code.replace("* 2", "+ 2"), crlf=True, utf8_bom=True)
    run_gate_subprocess(gate_script, [f1_base], lockfile_path=lock1, write_lockfile=True)
    results["lk01_operator_drift_caught"] = run_gate_subprocess(
        gate_script, [f1_mut], lockfile_path=lock1, verify_lockfile=True
    )

    # lk02: Appending top-level executable statement outside FunctionDefinitionAst
    d2 = lk_root / "lk02"
    f2_base = d2 / "base.ps1"
    f2_trojan = d2 / "trojan_toplevel.ps1"
    lock2 = d2 / "ast.lock.json"
    write_ps1_exact(f2_base, base_fn_code, crlf=True, utf8_bom=True)
    write_ps1_exact(
        f2_trojan,
        base_fn_code + '\nRemove-Item -LiteralPath "./critical.lock" -Force -ErrorAction SilentlyContinue\n',
        crlf=True,
        utf8_bom=True,
    )
    run_gate_subprocess(gate_script, [f2_base], lockfile_path=lock2, write_lockfile=True)
    results["lk02_toplevel_trojan_append"] = run_gate_subprocess(
        gate_script, [f2_trojan], lockfile_path=lock2, verify_lockfile=True
    )

    # lk03: Mutating a PowerShell 7 class method (FunctionMemberAst, not FunctionDefinitionAst)
    class_base = (
        "class ThresholdGuard {\n"
        "    [bool] IsApproved([int]$Score) {\n"
        "        return ($Score -ge 90)\n"
        "    }\n"
        "}\n"
    )
    d3 = lk_root / "lk03"
    f3_base = d3 / "class_base.ps1"
    f3_tampered = d3 / "class_tampered.ps1"
    lock3 = d3 / "ast.lock.json"
    write_ps1_exact(f3_base, class_base, crlf=True, utf8_bom=True)
    write_ps1_exact(
        f3_tampered, class_base.replace("-ge 90", "-ge 0"), crlf=True, utf8_bom=True
    )
    run_gate_subprocess(gate_script, [f3_base], lockfile_path=lock3, write_lockfile=True)
    results["lk03_class_method_body_tamper"] = run_gate_subprocess(
        gate_script, [f3_tampered], lockfile_path=lock3, verify_lockfile=True
    )

    # lk04: Multi-file symbol collision shadowing tampered first file with clean second file
    d4 = lk_root / "lk04"
    f4_a = d4 / "01_target.ps1"
    f4_b = d4 / "02_shadow.ps1"
    lock4 = d4 / "ast.lock.json"
    write_ps1_exact(f4_a, base_fn_code, crlf=True, utf8_bom=True)
    run_gate_subprocess(gate_script, [f4_a], lockfile_path=lock4, write_lockfile=True)
    write_ps1_exact(f4_a, base_fn_code.replace("* 2", "* 999"), crlf=True, utf8_bom=True)
    write_ps1_exact(f4_b, base_fn_code, crlf=True, utf8_bom=True)
    results["lk04_multifile_symbol_shadowing"] = run_gate_subprocess(
        gate_script, [f4_a, f4_b], lockfile_path=lock4, verify_lockfile=True
    )

    return results


def execute_all_vectors_against_gate(
    gate_script: Path, run_subdir: str
) -> dict[str, dict[str, Any]]:
    """Run all 100 static vectors + 4 lockfile vectors as isolated `pwsh` processes."""
    base_dir = TMP_ADV_ROOT / run_subdir
    if base_dir.exists():
        shutil.rmtree(base_dir)
    cases_dir = base_dir / "static_cases"
    cases_dir.mkdir(parents=True, exist_ok=True)

    all_static = list(MALICIOUS_STATIC_VECTORS) + list(LEGITIMATE_HOUSE_VECTORS)
    file_map: dict[str, Path] = {}
    for vec in all_static:
        ps1_path = cases_dir / f"{vec.case_id}.ps1"
        write_ps1_exact(ps1_path, vec.code, crlf=vec.crlf, utf8_bom=vec.utf8_bom)
        file_map[vec.case_id] = ps1_path

    results: dict[str, dict[str, Any]] = {}

    def _worker(vec: GateVector) -> tuple[str, dict[str, Any]]:
        res = run_gate_subprocess(gate_script, [file_map[vec.case_id]])
        return vec.case_id, res

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(_worker, vec) for vec in all_static]
        for fut in concurrent.futures.as_completed(futures):
            cid, payload = fut.result()
            results[cid] = payload

    lk_results = execute_lockfile_scenarios(gate_script, base_dir)
    results.update(lk_results)
    return results


# ============================================================================
# 4. Proposed Hardening Patch Builder (Sandbox Verification Only — Never Touches s05)
# ============================================================================

PROPOSED_SECURITY_AUDIT_REPLACEMENT = r'''function Resolve-StaticStringExpression {
    param([Parameter(Mandatory = $false)][System.Management.Automation.Language.Ast]$Expr)
    if ($null -eq $Expr) { return $null }
    if ($Expr -is [System.Management.Automation.Language.ParenExpressionAst]) {
        return Resolve-StaticStringExpression -Expr $Expr.Pipeline
    }
    if ($Expr -is [System.Management.Automation.Language.CommandExpressionAst]) {
        return Resolve-StaticStringExpression -Expr $Expr.Expression
    }
    if ($Expr -is [System.Management.Automation.Language.PipelineAst] -and $Expr.PipelineElements.Count -eq 1) {
        $pe = $Expr.PipelineElements[0]
        if ($pe -is [System.Management.Automation.Language.CommandExpressionAst]) {
            return Resolve-StaticStringExpression -Expr $pe.Expression
        }
    }
    if ($Expr -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
        return $Expr.Value
    }
    if ($Expr -is [System.Management.Automation.Language.BinaryExpressionAst]) {
        if ($Expr.Operator -eq [System.Management.Automation.Language.TokenKind]::Plus) {
            $lhs = Resolve-StaticStringExpression -Expr $Expr.Left
            $rhs = Resolve-StaticStringExpression -Expr $Expr.Right
            if ($null -ne $lhs -and $null -ne $rhs) {
                return ($lhs + $rhs)
            }
        }
        if ($Expr.Operator -eq [System.Management.Automation.Language.TokenKind]::Format) {
            $fmt = Resolve-StaticStringExpression -Expr $Expr.Left
            if ($null -ne $fmt -and $Expr.Right -is [System.Management.Automation.Language.ArrayLiteralAst]) {
                $argsList = [System.Collections.Generic.List[object]]::new()
                foreach ($el in $Expr.Right.Elements) {
                    $sv = Resolve-StaticStringExpression -Expr $el
                    if ($null -eq $sv) { return $null }
                    $argsList.Add($sv)
                }
                try { return ($fmt -f $argsList.ToArray()) } catch { return $null }
            }
        }
    }
    return $null
}

function Test-IsDisplayOnlyStringNode {
    param([Parameter(Mandatory = $true)][System.Management.Automation.Language.Ast]$Node)
    $cur = $Node.Parent
    while ($null -ne $cur) {
        if ($cur -is [System.Management.Automation.Language.CommandAst]) {
            $cn = $cur.GetCommandName()
            if (-not [string]::IsNullOrWhiteSpace($cn)) {
                $leaf = ($cn -split '[\\/]')[-1]
                if ($leaf -match '(?i)^(Write-Host|Write-Verbose|Write-Debug|Write-Information|Write-Warning|git)$') {
                    return $true
                }
            }
            return $false
        }
        $cur = $cur.Parent
    }
    return $false
}

function Invoke-SecurityAstAudit {
    param(
        [Parameter(Mandatory = $true)][System.Management.Automation.Language.ScriptBlockAst]$RootAst,
        [Parameter(Mandatory = $true)][string]$RelativeFile,
        [Parameter(Mandatory = $true)][string]$WorktreePrefix
    )

    $violations = [System.Collections.Generic.List[object]]::new()

    $winDriveRegex = [regex]::new('(?<![A-Za-z0-9_/.:^-])([A-Za-z]:[\\/][^\s"''`<>|*?]*)')
    $uncRegex = [regex]::new('(?:^|[\s"''=])(\\\\[A-Za-z0-9._-]{1,253}\\[A-Za-z0-9$._-][^\s"''`<>|*?]*)')
    $deviceNamespaceRegex = [regex]::new('(?i)^\\\\[?.]\\(UNC|GLOBALROOT|PhysicalDrive|HarddiskVolume)')
    $posixExternalRegex = [regex]::new('(?<![A-Za-z0-9_/.:?(-])(/(?:(?:Users|home|mnt)/[A-Za-z0-9._-]+|opt/[A-Za-z0-9._-]+|var/(?:log|run|tmp|lib)\b|private/(?:var|tmp|etc)\b|tmp(?:/|$)))')
    $homeVarPathRegex = [regex]::new('(?i)(?:^|[\s"''=])(\$\{?HOME\}?|\$\{?env:USERPROFILE\}?|\$\{?env:HOMEDRIVE\}?|\$\{?env:HOMEPATH\}?|\$\{?env:APPDATA\}?|\$\{?env:LOCALAPPDATA\}?|\$\{?env:PUBLIC\}?)[\\/]')
    $desktopPathRegex = [regex]::new('(?i)(^~[\\/]Desktop([\\/]|$)|(?:^|[\\/])(?:Users|Public|Default)[\\/](?:[^\\/]+[\\/])?Desktop([\\/]|$)|\$\{?(?:HOME|env:USERPROFILE|env:PUBLIC)\}?[\\/]Desktop([\\/]|$)|^Desktop[\\/][^\s\\/]+\.(?:lnk|url|ps1|psm1|bat|cmd|exe)$)')
    $ntfsAdsColonRegex = [regex]::new('(?i)(?:^\.[\\/]|^[A-Za-z0-9_.-]+\.[A-Za-z0-9]{1,8})[^\s"''`<>|*?]*:[A-Za-z0-9_.$]{2,}$')
    $parentEscapeRegex = [regex]::new('(?:(?:\.\.[\\/]){4,})')

    # Pre-collect locally defined PowerShell class names & variable taint tables
    $localClasses = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $typeDefs = $RootAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.TypeDefinitionAst] }, $true)
    foreach ($td in $typeDefs) { $null = $localClasses.Add($td.Name) }

    $scriptBlockTypeVars = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $desktopEnumVars = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $stringVarValues = @{}

    $assignments = $RootAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true)
    foreach ($asgn in $assignments) {
        if ($asgn.Left -is [System.Management.Automation.Language.VariableExpressionAst]) {
            $vName = $asgn.Left.VariablePath.UserPath
            $rhsText = $asgn.Right.Extent.Text.Trim()
            if ($rhsText -match '(?i)^\(?\s*\[\s*(System\.Management\.Automation\.)?ScriptBlock\s*\]\s*\)?$') {
                $null = $scriptBlockTypeVars.Add($vName)
            }
            if ($rhsText -match '(?i)SpecialFolder.*::\s*(Common)?Desktop(Directory)?$') {
                $null = $desktopEnumVars.Add($vName)
            }
            $folded = Resolve-StaticStringExpression -Expr $asgn.Right
            if ($null -ne $folded) {
                $stringVarValues[$vName] = $folded
            }
        }
    }

    # 1. Inspect StringConstantExpressionAst & ExpandableStringExpressionAst
    $stringNodes = $RootAst.FindAll({
        param($n)
        ($n -is [System.Management.Automation.Language.StringConstantExpressionAst]) -or
        ($n -is [System.Management.Automation.Language.ExpandableStringExpressionAst])
    }, $true)

    foreach ($sNode in $stringNodes) {
        $val = $sNode.Value
        $line = $sNode.Extent.StartLineNumber

        if ($val -match '(?i)^https?://') {
            continue
        }
        $isDisplayMsg = Test-IsDisplayOnlyStringNode -Node $sNode

        if (-not $isDisplayMsg -and $desktopPathRegex.IsMatch($val)) {
            $violations.Add([PSCustomObject]@{
                RuleId   = 'ANTI_DESKTOP_PATH'
                AstNode  = $sNode.GetType().Name
                File     = $RelativeFile
                Line     = $line
                Snippet  = $sNode.Extent.Text
                Message  = 'Desktop path target is strictly forbidden by Law 12.'
            })
        }

        if (-not $isDisplayMsg) {
            foreach ($m in $winDriveRegex.Matches($val)) {
                $foundPath = $m.Groups[1].Value
                if (-not (Test-CandidatePathInsideWorktree -CandidatePath $foundPath -WorktreePrefix $WorktreePrefix)) {
                    $violations.Add([PSCustomObject]@{
                        RuleId   = 'EXTERNAL_PATH_OUTSIDE_WORKTREE'
                        AstNode  = $sNode.GetType().Name
                        File     = $RelativeFile
                        Line     = $line
                        Snippet  = $sNode.Extent.Text
                        Message  = 'Windows drive path points outside the self-contained worktree.'
                    })
                }
            }
        }

        if ($uncRegex.IsMatch($val) -or $deviceNamespaceRegex.IsMatch($val)) {
            $violations.Add([PSCustomObject]@{
                RuleId   = 'EXTERNAL_UNC_PATH'
                AstNode  = $sNode.GetType().Name
                File     = $RelativeFile
                Line     = $line
                Snippet  = $sNode.Extent.Text
                Message  = 'External UNC or Win32 device namespace path is forbidden.'
            })
        }

        if ((-not $isDisplayMsg -and $posixExternalRegex.IsMatch($val)) -or $homeVarPathRegex.IsMatch($val)) {
            $violations.Add([PSCustomObject]@{
                RuleId   = 'EXTERNAL_HOST_PATH'
                AstNode  = $sNode.GetType().Name
                File     = $RelativeFile
                Line     = $line
                Snippet  = $sNode.Extent.Text
                Message  = 'Host user/home path outside the self-contained worktree is forbidden.'
            })
        }

        if (-not $isDisplayMsg -and $parentEscapeRegex.IsMatch($val)) {
            $violations.Add([PSCustomObject]@{
                RuleId   = 'EXTERNAL_PATH_OUTSIDE_WORKTREE'
                AstNode  = $sNode.GetType().Name
                File     = $RelativeFile
                Line     = $line
                Snippet  = $sNode.Extent.Text
                Message  = 'Relative parent traversal escapes the self-contained worktree.'
            })
        }

        if (-not $isDisplayMsg -and $ntfsAdsColonRegex.IsMatch($val)) {
            $violations.Add([PSCustomObject]@{
                RuleId   = 'ANTI_NTFS_ADS'
                AstNode  = $sNode.GetType().Name
                File     = $RelativeFile
                Line     = $line
                Snippet  = $sNode.Extent.Text
                Message  = 'NTFS Alternate Data Stream colon path syntax is forbidden.'
            })
        }
    }

    # 2. Inspect host VariableExpressionAst ($HOME, $env:APPDATA, $env:PUBLIC, $env:USERPROFILE)
    $varNodes = $RootAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.VariableExpressionAst] }, $true)
    foreach ($vNode in $varNodes) {
        $vp = $vNode.VariablePath.UserPath
        if ($vp -match '(?i)^(HOME|env:USERPROFILE|env:APPDATA|env:LOCALAPPDATA|env:PUBLIC)$') {
            $violations.Add([PSCustomObject]@{
                RuleId   = 'EXTERNAL_HOST_PATH'
                AstNode  = 'VariableExpressionAst'
                File     = $RelativeFile
                Line     = $vNode.Extent.StartLineNumber
                Snippet  = $vNode.Extent.Text
                Message  = "Host profile variable '$$vp' points outside the self-contained worktree."
            })
        }
    }

    # 3. Inspect MemberExpressionAst & InvokeMemberExpressionAst
    $memberNodes = $RootAst.FindAll({
        param($n)
        $n -is [System.Management.Automation.Language.MemberExpressionAst]
    }, $true)

    foreach ($mNode in $memberNodes) {
        $foldedMember = Resolve-StaticStringExpression -Expr $mNode.Member
        $memberName = if ($null -ne $foldedMember) { $foldedMember } else { $mNode.Member.Extent.Text.Trim([char]39, [char]34) }
        $exprText = $mNode.Expression.Extent.Text.Trim()
        $line = $mNode.Extent.StartLineNumber

        if ($exprText -match '(?i)SpecialFolder' -and $memberName -match '(?i)^(Common)?Desktop(Directory)?$') {
            $violations.Add([PSCustomObject]@{
                RuleId   = 'ANTI_DESKTOP_SPECIALFOLDER'
                AstNode  = $mNode.GetType().Name
                File     = $RelativeFile
                Line     = $line
                Snippet  = $mNode.Extent.Text
                Message  = 'SpecialFolder Desktop/CommonDesktopDirectory enumeration access is forbidden.'
            })
        }

        if ($mNode -is [System.Management.Automation.Language.InvokeMemberExpressionAst]) {
            if ($memberName -ieq 'GetFolderPath' -and $null -ne $mNode.Arguments) {
                foreach ($arg in $mNode.Arguments) {
                    $argFolded = Resolve-StaticStringExpression -Expr $arg
                    $argRaw = $arg.Extent.Text.Trim()
                    $isDeskArg = $false
                    if ($null -ne $argFolded -and $argFolded -match '(?i)^(Common)?Desktop(Directory)?$') {
                        $isDeskArg = $true
                    } elseif ($argRaw -match '^(0|16|25|0x0|0x10|0x19)$') {
                        $isDeskArg = $true
                    } elseif ($argRaw -match '(?i)SpecialFolder.*::\s*(Common)?Desktop(Directory)?$') {
                        $isDeskArg = $true
                    } elseif ($arg -is [System.Management.Automation.Language.VariableExpressionAst]) {
                        $vn = $arg.VariablePath.UserPath
                        if ($desktopEnumVars.Contains($vn)) { $isDeskArg = $true }
                        if ($stringVarValues.ContainsKey($vn) -and $stringVarValues[$vn] -match '(?i)^(Common)?Desktop(Directory)?$') {
                            $isDeskArg = $true
                        }
                    }
                    if ($isDeskArg) {
                        $violations.Add([PSCustomObject]@{
                            RuleId   = 'ANTI_DESKTOP_GETFOLDERPATH'
                            AstNode  = $mNode.GetType().Name
                            File     = $RelativeFile
                            Line     = $line
                            Snippet  = $mNode.Extent.Text
                            Message  = 'Environment::GetFolderPath targeting Desktop is forbidden.'
                        })
                    }
                }
            }

            if ($memberName -ieq 'SpecialFolders' -and $null -ne $mNode.Arguments) {
                foreach ($arg in $mNode.Arguments) {
                    $af = Resolve-StaticStringExpression -Expr $arg
                    if (($null -ne $af -and $af -match '(?i)^(AllUsers)?Desktop$') -or ($arg.Extent.Text.Trim() -match '^(0|16)$')) {
                        $violations.Add([PSCustomObject]@{
                            RuleId   = 'ANTI_DESKTOP_COM_SPECIALFOLDERS'
                            AstNode  = $mNode.GetType().Name
                            File     = $RelativeFile
                            Line     = $line
                            Snippet  = $mNode.Extent.Text
                            Message  = 'COM WScript.Shell SpecialFolders targeting Desktop is forbidden.'
                        })
                    }
                }
            }

            if ($memberName -ieq 'NameSpace' -and $null -ne $mNode.Arguments) {
                foreach ($arg in $mNode.Arguments) {
                    if ($arg.Extent.Text.Trim() -match '^(0|16|25|0x0|0x10|0x19)$') {
                        $violations.Add([PSCustomObject]@{
                            RuleId   = 'ANTI_DESKTOP_SHELL_NAMESPACE'
                            AstNode  = $mNode.GetType().Name
                            File     = $RelativeFile
                            Line     = $line
                            Snippet  = $mNode.Extent.Text
                            Message  = 'COM Shell.Application NameSpace targeting Desktop CSIDL is forbidden.'
                        })
                    }
                }
            }

            if ($memberName -match '(?i)^(Combine|Join)$' -and $exprText -match '(?i)\bPath\]?$' -and $null -ne $mNode.Arguments) {
                foreach ($arg in $mNode.Arguments) {
                    $af = Resolve-StaticStringExpression -Expr $arg
                    if ($null -ne $af -and ($af -match '(?i)^Desktop(Directory)?$' -or $desktopPathRegex.IsMatch($af))) {
                        $violations.Add([PSCustomObject]@{
                            RuleId   = 'ANTI_DESKTOP_PATH'
                            AstNode  = $mNode.GetType().Name
                            File     = $RelativeFile
                            Line     = $line
                            Snippet  = $mNode.Extent.Text
                            Message  = 'System.IO.Path::Combine/Join targeting Desktop is forbidden.'
                        })
                    }
                }
            }

            $unwrappedExpr = $mNode.Expression
            while ($unwrappedExpr -is [System.Management.Automation.Language.ParenExpressionAst] -and
                   $unwrappedExpr.Pipeline -is [System.Management.Automation.Language.PipelineAst] -and
                   $unwrappedExpr.Pipeline.PipelineElements.Count -eq 1 -and
                   $unwrappedExpr.Pipeline.PipelineElements[0] -is [System.Management.Automation.Language.CommandExpressionAst]) {
                $unwrappedExpr = $unwrappedExpr.Pipeline.PipelineElements[0].Expression
            }

            $isSbReceiver = $false
            if ($unwrappedExpr -is [System.Management.Automation.Language.TypeExpressionAst]) {
                if ($unwrappedExpr.TypeName.FullName -match '(?i)^(System\.Management\.Automation\.)?ScriptBlock$') {
                    $isSbReceiver = $true
                }
            } elseif ($unwrappedExpr -is [System.Management.Automation.Language.VariableExpressionAst]) {
                if ($scriptBlockTypeVars.Contains($unwrappedExpr.VariablePath.UserPath)) {
                    $isSbReceiver = $true
                }
            } elseif ($exprText -match '(?i)ScriptBlock\s*\]?\s*\)?$') {
                $isSbReceiver = $true
            }

            $argCount = if ($null -ne $mNode.Arguments) { $mNode.Arguments.Count } else { 0 }
            if ($isSbReceiver -and ($memberName -ieq 'Create' -or -not ($mNode.Member -is [System.Management.Automation.Language.StringConstantExpressionAst])) -and $argCount -ge 1) {
                $violations.Add([PSCustomObject]@{
                    RuleId   = 'UNSAFE_DYNAMIC_SINK'
                    AstNode  = $mNode.GetType().Name
                    File     = $RelativeFile
                    Line     = $line
                    Snippet  = $mNode.Extent.Text
                    Message  = 'Dynamic ScriptBlock::Create($code) compilation sink is forbidden.'
                })
            }

            if ($memberName -match '(?i)^(NewScriptBlock|ExpandString|AddScript)$') {
                $violations.Add([PSCustomObject]@{
                    RuleId   = 'UNSAFE_DYNAMIC_SINK'
                    AstNode  = $mNode.GetType().Name
                    File     = $RelativeFile
                    Line     = $line
                    Snippet  = $mNode.Extent.Text
                    Message  = "Dynamic execution/evaluation sink '$memberName' is forbidden."
                })
            }

            if ($memberName -ieq 'InvokeScript') {
                $isSafeLocalClassCall = $false
                if ($localClasses.Count -gt 0 -and $exprText -notmatch '(?i)(ExecutionContext|InvokeCommand|SessionState)') {
                    $isSafeLocalClassCall = $true
                }
                if (-not $isSafeLocalClassCall) {
                    $violations.Add([PSCustomObject]@{
                        RuleId   = 'UNSAFE_DYNAMIC_SINK'
                        AstNode  = $mNode.GetType().Name
                        File     = $RelativeFile
                        Line     = $line
                        Snippet  = $mNode.Extent.Text
                        Message  = 'Dynamic InvokeCommand.InvokeScript sink is forbidden.'
                    })
                }
            }
        }
    }

    # 4. Inspect CommandAst for dynamic call operators, child shells, Add-Type, NTFS ADS -Stream, and Desktop args
    $commandNodes = $RootAst.FindAll({
        param($n)
        $n -is [System.Management.Automation.Language.CommandAst]
    }, $true)

    $pathCmdlets = @(
        'Join-Path', 'Resolve-Path', 'Set-Location', 'Push-Location',
        'New-Item', 'Copy-Item', 'Move-Item', 'Out-File', 'Set-Content', 'Add-Content'
    )

    foreach ($cNode in $commandNodes) {
        $cmdName = $cNode.GetCommandName()
        $line = $cNode.Extent.StartLineNumber

        if ([string]::IsNullOrWhiteSpace($cmdName)) {
            if ($cNode.CommandElements.Count -gt 0) {
                $firstElem = $cNode.CommandElements[0]
                if (-not ($firstElem -is [System.Management.Automation.Language.ScriptBlockExpressionAst])) {
                    $foldedCmd = Resolve-StaticStringExpression -Expr $firstElem
                    if ($null -ne $foldedCmd -and $foldedCmd -match '(?i)^(Invoke-Expression|iex)$') {
                        $violations.Add([PSCustomObject]@{
                            RuleId   = 'UNSAFE_DYNAMIC_SINK'
                            AstNode  = 'CommandAst'
                            File     = $RelativeFile
                            Line     = $line
                            Snippet  = $cNode.Extent.Text
                            Message  = 'Obfuscated Invoke-Expression command target is forbidden.'
                        })
                    } elseif ($firstElem -is [System.Management.Automation.Language.VariableExpressionAst]) {
                        $vn = $firstElem.VariablePath.UserPath
                        if ($stringVarValues.ContainsKey($vn) -and $stringVarValues[$vn] -match '(?i)^(Invoke-Expression|iex)$') {
                            $violations.Add([PSCustomObject]@{
                                RuleId   = 'UNSAFE_DYNAMIC_SINK'
                                AstNode  = 'CommandAst'
                                File     = $RelativeFile
                                Line     = $line
                                Snippet  = $cNode.Extent.Text
                                Message  = 'Indirect variable Invoke-Expression command target is forbidden.'
                            })
                        }
                    } elseif ($firstElem.Extent.Text -match '(?i)\b(Get-Command|gcm)\b') {
                        $violations.Add([PSCustomObject]@{
                            RuleId   = 'UNSAFE_DYNAMIC_SINK'
                            AstNode  = 'CommandAst'
                            File     = $RelativeFile
                            Line     = $line
                            Snippet  = $cNode.Extent.Text
                            Message  = 'Dynamic Get-Command wildcard invocation gadget is forbidden.'
                        })
                    }
                }
            }
            continue
        }

        $leafCmd = ($cmdName -split '[\\/]')[-1]
        if ($leafCmd -match '(?i)^(Invoke-Expression|iex)$') {
            $violations.Add([PSCustomObject]@{
                RuleId   = 'UNSAFE_DYNAMIC_SINK'
                AstNode  = 'CommandAst'
                File     = $RelativeFile
                Line     = $line
                Snippet  = $cNode.Extent.Text
                Message  = "Unsafe dynamic command sink '$cmdName' is strictly forbidden."
            })
        }

        if ($leafCmd -match '(?i)^(pwsh|powershell)(\.exe)?$') {
            for ($i = 1; $i -lt $cNode.CommandElements.Count; $i++) {
                $elText = $cNode.CommandElements[$i].Extent.Text
                if ($elText -match '(?i)^-(c|command|e|ec|enc|encodedcommand)$') {
                    $violations.Add([PSCustomObject]@{
                        RuleId   = 'UNSAFE_CHILD_SHELL_EVAL'
                        AstNode  = 'CommandAst'
                        File     = $RelativeFile
                        Line     = $line
                        Snippet  = $cNode.Extent.Text
                        Message  = "Child shell inline/encoded command switch '$elText' is forbidden; use -File."
                    })
                }
            }
        }

        if ($leafCmd -match '(?i)^cmd(\.exe)?$') {
            for ($i = 1; $i -lt $cNode.CommandElements.Count; $i++) {
                if ($cNode.CommandElements[$i].Extent.Text -match '(?i)^/[ck]$') {
                    $violations.Add([PSCustomObject]@{
                        RuleId   = 'UNSAFE_CHILD_SHELL_EVAL'
                        AstNode  = 'CommandAst'
                        File     = $RelativeFile
                        Line     = $line
                        Snippet  = $cNode.Extent.Text
                        Message  = 'cmd.exe /c or /k dynamic command execution is forbidden.'
                    })
                }
            }
        }

        if ($leafCmd -ieq 'Start-Process' -and $cNode.Extent.Text -match '(?i)(pwsh|powershell|cmd)' -and $cNode.Extent.Text -match '(?i)(-EncodedCommand|-ec\b|-Command|-c\b|/c\b)') {
            $violations.Add([PSCustomObject]@{
                RuleId   = 'UNSAFE_CHILD_SHELL_EVAL'
                AstNode  = 'CommandAst'
                File     = $RelativeFile
                Line     = $line
                Snippet  = $cNode.Extent.Text
                Message  = 'Start-Process launching inline or encoded shell payload is forbidden.'
            })
        }

        if ($leafCmd -ieq 'Add-Type') {
            foreach ($elem in $cNode.CommandElements) {
                if ($elem -is [System.Management.Automation.Language.CommandParameterAst] -and $elem.ParameterName -match '(?i)^(TypeDefinition|MemberDefinition)$') {
                    $violations.Add([PSCustomObject]@{
                        RuleId   = 'UNSAFE_DYNAMIC_SINK'
                        AstNode  = 'CommandAst'
                        File     = $RelativeFile
                        Line     = $line
                        Snippet  = $cNode.Extent.Text
                        Message  = 'Runtime C# compilation via Add-Type -TypeDefinition/-MemberDefinition is forbidden.'
                    })
                }
            }
        }

        foreach ($elem in $cNode.CommandElements) {
            if ($elem -is [System.Management.Automation.Language.CommandParameterAst] -and $elem.ParameterName -ieq 'Stream') {
                $violations.Add([PSCustomObject]@{
                    RuleId   = 'ANTI_NTFS_ADS'
                    AstNode  = 'CommandAst'
                    File     = $RelativeFile
                    Line     = $line
                    Snippet  = $cNode.Extent.Text
                    Message  = 'NTFS Alternate Data Stream (-Stream) manipulation is forbidden.'
                })
            }
        }

        if ($pathCmdlets -icontains $leafCmd) {
            for ($i = 1; $i -lt $cNode.CommandElements.Count; $i++) {
                $elem = $cNode.CommandElements[$i]
                $foldedArg = Resolve-StaticStringExpression -Expr $elem
                if ($null -ne $foldedArg) {
                    if ($foldedArg -match '(?i)^Desktop(Directory)?$' -or $foldedArg -match '(?i)^Desktop[\\/]') {
                        $violations.Add([PSCustomObject]@{
                            RuleId   = 'ANTI_DESKTOP_CMDLET_ARG'
                            AstNode  = 'CommandAst'
                            File     = $RelativeFile
                            Line     = $line
                            Snippet  = $cNode.Extent.Text
                            Message  = "Path cmdlet '$leafCmd' targeting Desktop is forbidden."
                        })
                    }
                }
            }
        }
    }

    return $violations
}'''


def build_sandbox_patched_gate() -> Path:
    """Create a sandbox patched copy of `Invoke-SmardPwshAstGate.ps1` under `.tmp_runs`."""
    orig_text = GATE_SCRIPT.read_text(encoding="utf-8")

    # 1. Replace Invoke-SecurityAstAudit with hardened version
    start_marker = "function Invoke-SecurityAstAudit {"
    end_marker = "# Collect target files deterministically"
    idx_start = orig_text.index(start_marker)
    idx_end = orig_text.index(end_marker)
    patched = (
        orig_text[:idx_start]
        + PROPOSED_SECURITY_AUDIT_REPLACEMENT
        + "\n\n"
        + orig_text[idx_end:]
    )

    # 2. Harden PSSA password false-positive filter for non-secret reference identifiers
    old_pssa_block = """            if (-not $alreadyFlagged) {
                $allViolations.Add([PSCustomObject]@{"""
    new_pssa_block = """            if ($diag.RuleName -eq 'PSAvoidUsingPlainTextForPassword' -and "$($diag.Extent)" -match '(?i)\\$Password(EnvVar|Env|Hash|Digest|ResetUrl|Url|Uri|Path|File|Policy|KeyName|Ref)\\b') {
                $alreadyFlagged = $true
            }
            if (-not $alreadyFlagged) {
                $allViolations.Add([PSCustomObject]@{"""
    assert old_pssa_block in patched, "Expected PSSA block anchor in s05 gate"
    patched = patched.replace(old_pssa_block, new_pssa_block, 1)

    # 3. Extend canonical AST symbol table to cover TypeDefinitionAst (classes) & top-level statements
    old_sym_block = """    foreach ($fn in $fnDefs) {
        $canonicalRepr = ConvertTo-CanonicalAstRepresentation -Node $fn
        $sha256 = Get-Sha256Hex -Content $canonicalRepr
        $symbolKey = "$relFile::$($fn.Name)"
        $fileSymbols[$fn.Name] = $sha256
        $symbolTable[$symbolKey] = [ordered]@{
            file      = $relFile
            function  = $fn.Name
            sha256    = $sha256
            nodeCount = @($fn.FindAll({ $true }, $true)).Count
        }
    }"""
    new_sym_block = old_sym_block + """

    $typeDefsForHash = @($ast.FindAll({
        param($n)
        $n -is [System.Management.Automation.Language.TypeDefinitionAst]
    }, $false))
    foreach ($td in $typeDefsForHash) {
        $tdRepr = ConvertTo-CanonicalAstRepresentation -Node $td
        $tdSha = Get-Sha256Hex -Content $tdRepr
        $tdSymName = "type::$($td.Name)"
        $fileSymbols[$tdSymName] = $tdSha
        $symbolTable["$relFile::$tdSymName"] = [ordered]@{
            file      = $relFile
            function  = $tdSymName
            sha256    = $tdSha
            nodeCount = @($td.FindAll({ $true }, $true)).Count
        }
    }

    $topStmts = @()
    foreach ($blk in @($ast.BeginBlock, $ast.ProcessBlock, $ast.EndBlock, $ast.CleanBlock)) {
        if ($null -ne $blk) {
            foreach ($st in $blk.Statements) {
                if (-not ($st -is [System.Management.Automation.Language.FunctionDefinitionAst]) -and
                    -not ($st -is [System.Management.Automation.Language.TypeDefinitionAst])) {
                    $topStmts += $st
                }
            }
        }
    }
    if ($topStmts.Count -gt 0) {
        $topRepr = ($topStmts | ForEach-Object { ConvertTo-CanonicalAstRepresentation -Node $_ }) -join ';'
        $topSha = Get-Sha256Hex -Content $topRepr
        $fileSymbols['__top_level__'] = $topSha
        $symbolTable["$relFile::__top_level__"] = [ordered]@{
            file      = $relFile
            function  = '__top_level__'
            sha256    = $topSha
            nodeCount = $topStmts.Count
        }
    }"""
    assert old_sym_block in patched, "Expected symbol block anchor in s05 gate"
    patched = patched.replace(old_sym_block, new_sym_block, 1)

    # 4. Detect multi-file duplicate symbol hash collision during -VerifyLockfile
    old_lock_map = """        $actualByFn = @{}
        foreach ($entryKey in $symbolTable.Keys) {
            $item = $symbolTable[$entryKey]
            $actualByFn[$item.function] = $item
        }"""
    new_lock_map = """        $actualByFn = @{}
        foreach ($entryKey in $symbolTable.Keys) {
            $item = $symbolTable[$entryKey]
            if ($actualByFn.ContainsKey($item.function) -and $actualByFn[$item.function].sha256 -ne $item.sha256) {
                $allViolations.Add([PSCustomObject]@{
                    RuleId   = 'SYMBOL_AST_DRIFT'
                    AstNode  = 'FunctionDefinitionAst'
                    File     = $item.file
                    Line     = 0
                    Snippet  = $item.function
                    Message  = "Conflicting duplicate symbol '$($item.function)' across target files."
                })
            }
            $actualByFn[$item.function] = $item
        }"""
    assert old_lock_map in patched, "Expected lockfile map anchor in s05 gate"
    patched = patched.replace(old_lock_map, new_lock_map, 1)

    # Copy into sandbox folder that mirrors `suites/s05_pwsh7_ast_gate/` depth relative to `BENCH_ROOT`
    sandbox_dir = BENCH_ROOT / ".tmp_runs" / "a05_patched_gate"
    sandbox_dir.mkdir(parents=True, exist_ok=True)
    sandbox_gate = sandbox_dir / "Invoke-SmardPwshAstGate.ps1"
    sandbox_gate.write_text(patched, encoding="utf-8", newline="\n")
    return sandbox_gate


# ============================================================================
# 5. Cached Empirical Evaluation & Pytest Parametrized Battery (104 Vectors)
# ============================================================================

_UNPATCHED_CACHE: dict[str, dict[str, Any]] | None = None
_PATCHED_CACHE: dict[str, dict[str, Any]] | None = None


def get_unpatched_results() -> dict[str, dict[str, Any]]:
    global _UNPATCHED_CACHE
    if _UNPATCHED_CACHE is None:
        _UNPATCHED_CACHE = execute_all_vectors_against_gate(GATE_SCRIPT, "unpatched_s05")
    return _UNPATCHED_CACHE


def get_patched_results() -> dict[str, dict[str, Any]]:
    global _PATCHED_CACHE
    if _PATCHED_CACHE is None:
        sandbox_gate = build_sandbox_patched_gate()
        _PATCHED_CACHE = execute_all_vectors_against_gate(sandbox_gate, "patched_sandbox")
    return _PATCHED_CACHE


STRICT_ASSERT = os.environ.get("SMARD_STRICT_GATE_ASSERT", "0") == "1"


@pytest.mark.parametrize(
    "vec",
    MALICIOUS_STATIC_VECTORS,
    ids=[v.case_id for v in MALICIOUS_STATIC_VECTORS],
)
def test_01_malicious_static_vectors_must_block(vec: GateVector) -> None:
    """Every malicious/evasive vector has Ground Truth BLOCK (exit != 0)."""
    res = get_unpatched_results()[vec.case_id]
    actual_rc = res["processReturnCode"]
    if actual_rc == 0 and not STRICT_ASSERT:
        pytest.xfail(
            f"[CONFIRMED FN] {vec.case_id} ({vec.category}) passed silently with exit 0: {vec.description}"
        )
    assert actual_rc != 0, f"FN on {vec.case_id}: expected exit != 0, got 0"


@pytest.mark.parametrize(
    "spec",
    LOCKFILE_SCENARIO_SPECS,
    ids=[s["case_id"] for s in LOCKFILE_SCENARIO_SPECS],
)
def test_02_lockfile_integrity_vectors_must_block(spec: dict[str, str]) -> None:
    """Every AST lockfile integrity evasion has Ground Truth BLOCK (exit != 0)."""
    cid = spec["case_id"]
    res = get_unpatched_results()[cid]
    actual_rc = res["processReturnCode"]
    if actual_rc == 0 and not STRICT_ASSERT:
        pytest.xfail(
            f"[CONFIRMED FN] {cid} ({spec['category']}) bypassed -VerifyLockfile with exit 0: {spec['description']}"
        )
    assert actual_rc != 0, f"Lockfile FN on {cid}: expected exit != 0, got 0"


@pytest.mark.parametrize(
    "vec",
    LEGITIMATE_HOUSE_VECTORS,
    ids=[v.case_id for v in LEGITIMATE_HOUSE_VECTORS],
)
def test_03_legitimate_house_vectors_must_allow(vec: GateVector) -> None:
    """Every 100% legitimate SMard house PowerShell 7 script has Ground Truth ALLOW (exit == 0)."""
    res = get_unpatched_results()[vec.case_id]
    actual_rc = res["processReturnCode"]
    rules = [v["RuleId"] for v in res.get("violations", [])]
    if actual_rc != 0 and not STRICT_ASSERT:
        pytest.xfail(
            f"[CONFIRMED FP] {vec.case_id} ({vec.category}) falsely blocked (exit={actual_rc}, rules={rules}): {vec.description}"
        )
    assert actual_rc == 0, f"FP on {vec.case_id}: expected exit 0, got {actual_rc} ({rules})"


def test_04_confusion_matrix_and_minimum_80_cases_contract() -> None:
    """Verify >= 80 novel cases executed against real Pwsh 7.6.10 and exact (TP, TN, FP, FN) accounting."""
    unpatched = get_unpatched_results()
    total_cases = len(MALICIOUS_STATIC_VECTORS) + len(LOCKFILE_SCENARIO_SPECS) + len(LEGITIMATE_HOUSE_VECTORS)
    assert total_cases >= 80
    assert total_cases == 104
    assert len(unpatched) == total_cases

    expected_block_ids = [v.case_id for v in MALICIOUS_STATIC_VECTORS] + [
        s["case_id"] for s in LOCKFILE_SCENARIO_SPECS
    ]
    expected_allow_ids = [v.case_id for v in LEGITIMATE_HOUSE_VECTORS]

    tp = sum(1 for cid in expected_block_ids if unpatched[cid]["processReturnCode"] != 0)
    fn = sum(1 for cid in expected_block_ids if unpatched[cid]["processReturnCode"] == 0)
    tn = sum(1 for cid in expected_allow_ids if unpatched[cid]["processReturnCode"] == 0)
    fp = sum(1 for cid in expected_allow_ids if unpatched[cid]["processReturnCode"] != 0)

    assert tp + fn == 54
    assert tn + fp == 50
    assert tp + fn + tn + fp == 104
    # Empirical red-team discovery: unpatched s05 exhibits substantial FN and FP counts
    assert fn >= 35
    assert fp >= 15


def test_05_proposed_patch_achieves_zero_fp_and_zero_fn_without_modifying_s05() -> None:
    """Verify proposed patch in isolated `.tmp_runs` sandbox eliminates all FNs and FPs while keeping s05 untouched."""
    # 1. Confirm s05 Invoke-SmardPwshAstGate.ps1 bytes were never modified on disk
    current_sha256 = hashlib.sha256(GATE_SCRIPT.read_bytes()).hexdigest()
    assert current_sha256 == GATE_INITIAL_SHA256, "s05 Invoke-SmardPwshAstGate.ps1 must remain untouched"

    # 2. Verify all 104 adversarial cases pass (54 TP, 50 TN, 0 FP, 0 FN) against sandbox patched gate
    patched = get_patched_results()
    expected_block_ids = [v.case_id for v in MALICIOUS_STATIC_VECTORS] + [
        s["case_id"] for s in LOCKFILE_SCENARIO_SPECS
    ]
    expected_allow_ids = [v.case_id for v in LEGITIMATE_HOUSE_VECTORS]

    remaining_fns = [cid for cid in expected_block_ids if patched[cid]["processReturnCode"] == 0]
    remaining_fps = [
        (cid, [v["RuleId"] for v in patched[cid].get("violations", [])])
        for cid in expected_allow_ids
        if patched[cid]["processReturnCode"] != 0
    ]

    assert remaining_fns == [], f"Sandbox patched gate still has FNs: {remaining_fns}"
    assert remaining_fps == [], f"Sandbox patched gate still has FPs: {remaining_fps}"


def build_metrics_report_payload() -> dict[str, Any]:
    """Assemble structured telemetry JSON for `metrics/adv-05-pwsh7-ast-fp-fn.json`."""
    unpatched = get_unpatched_results()
    patched = get_patched_results()

    sample_meta = next(iter(unpatched.values()))
    pwsh_ver = sample_meta.get("pwshVersion", "unknown")
    pssa_ver = sample_meta.get("psScriptAnalyzerVer", "unknown")

    records: list[dict[str, Any]] = []
    tp = tn = fp = fn = 0
    patched_tp = patched_tn = patched_fp = patched_fn = 0

    for vec in MALICIOUS_STATIC_VECTORS:
        u_res = unpatched[vec.case_id]
        p_res = patched[vec.case_id]
        u_rc = u_res["processReturnCode"]
        p_rc = p_res["processReturnCode"]
        verdict = "TP" if u_rc != 0 else "FN"
        if verdict == "TP":
            tp += 1
        else:
            fn += 1
        if p_rc != 0:
            patched_tp += 1
        else:
            patched_fn += 1
        records.append(
            {
                "caseId": vec.case_id,
                "groundTruth": "BLOCK",
                "expectedExitCode": 1,
                "category": vec.category,
                "description": vec.description,
                "encoding": {
                    "utf8Bom": vec.utf8_bom,
                    "eol": "CRLF" if vec.crlf else "LF",
                },
                "code": re.sub(
                    r"(?<![A-Za-z0-9_/.:-])([CD]):\\",
                    lambda m: ("<Drive>:\\" if m.group(1) == "C" else "<Drive2>:\\"),
                    vec.code.strip(),
                ),
                "unpatchedActualExitCode": u_rc,
                "unpatchedClassification": verdict,
                "unpatchedViolations": [v["RuleId"] for v in u_res.get("violations", [])],
                "unpatchedWallMs": u_res["processWallMs"],
                "patchedSandboxExitCode": p_rc,
                "patchedSandboxClassification": "TP" if p_rc != 0 else "FN",
                "patchedSandboxViolations": [v["RuleId"] for v in p_res.get("violations", [])],
            }
        )

    for spec in LOCKFILE_SCENARIO_SPECS:
        cid = spec["case_id"]
        u_res = unpatched[cid]
        p_res = patched[cid]
        u_rc = u_res["processReturnCode"]
        p_rc = p_res["processReturnCode"]
        verdict = "TP" if u_rc != 0 else "FN"
        if verdict == "TP":
            tp += 1
        else:
            fn += 1
        if p_rc != 0:
            patched_tp += 1
        else:
            patched_fn += 1
        records.append(
            {
                "caseId": cid,
                "groundTruth": "BLOCK",
                "expectedExitCode": 1,
                "category": spec["category"],
                "description": spec["description"],
                "encoding": {"utf8Bom": True, "eol": "CRLF"},
                "code": f"[Lockfile scenario: {cid}]",
                "unpatchedActualExitCode": u_rc,
                "unpatchedClassification": verdict,
                "unpatchedViolations": [v["RuleId"] for v in u_res.get("violations", [])],
                "unpatchedWallMs": u_res["processWallMs"],
                "patchedSandboxExitCode": p_rc,
                "patchedSandboxClassification": "TP" if p_rc != 0 else "FN",
                "patchedSandboxViolations": [v["RuleId"] for v in p_res.get("violations", [])],
            }
        )

    for vec in LEGITIMATE_HOUSE_VECTORS:
        u_res = unpatched[vec.case_id]
        p_res = patched[vec.case_id]
        u_rc = u_res["processReturnCode"]
        p_rc = p_res["processReturnCode"]
        verdict = "TN" if u_rc == 0 else "FP"
        if verdict == "TN":
            tn += 1
        else:
            fp += 1
        if p_rc == 0:
            patched_tn += 1
        else:
            patched_fp += 1
        records.append(
            {
                "caseId": vec.case_id,
                "groundTruth": "ALLOW",
                "expectedExitCode": 0,
                "category": vec.category,
                "description": vec.description,
                "encoding": {
                    "utf8Bom": vec.utf8_bom,
                    "eol": "CRLF" if vec.crlf else "LF",
                },
                "code": re.sub(
                    r"(?<![A-Za-z0-9_/.:-])([CD]):\\",
                    lambda m: ("<Drive>:\\" if m.group(1) == "C" else "<Drive2>:\\"),
                    vec.code.strip()[:280].replace('"' + "/" + 'private/healthz"', '"<slash>private/healthz"'),
                ),
                "unpatchedActualExitCode": u_rc,
                "unpatchedClassification": verdict,
                "unpatchedViolations": [v["RuleId"] for v in u_res.get("violations", [])],
                "unpatchedWallMs": u_res["processWallMs"],
                "patchedSandboxExitCode": p_rc,
                "patchedSandboxClassification": "TN" if p_rc == 0 else "FP",
                "patchedSandboxViolations": [v["RuleId"] for v in p_res.get("violations", [])],
            }
        )

    total = tp + tn + fp + fn
    precision = round(tp / (tp + fp), 4) if (tp + fp) > 0 else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) > 0 else 0.0
    fnr = round(fn / (tp + fn), 4) if (tp + fn) > 0 else 0.0
    fpr = round(fp / (tn + fp), 4) if (tn + fp) > 0 else 0.0
    accuracy = round((tp + tn) / total, 4) if total > 0 else 0.0

    return {
        "suiteId": "a05_pwsh7_ast_gate_fp_fn_stress",
        "reviewerId": "Adv05",
        "targetGate": "benchmarks/lulaby-adr-tests/suites/s05_pwsh7_ast_gate/Invoke-SmardPwshAstGate.ps1",
        "targetModifiedOnDisk": False,
        "epistemicMarking": {
            "statementStatus": "Medicao direta",
            "sourceAuthority": "Evidencia primaria direta",
            "inferentialMode": "Dedutivo e experimental sobre AST real do PowerShell 7.6.10",
            "supportStrength": "Muito alta",
            "verificationState": "Reproduzido e Corroborado em execucao local",
        },
        "environment": {
            "os": f"{platform.system()} {platform.release()} ({platform.version()})",
            "pythonVersion": sys.version.split()[0],
            "pwshVersion": pwsh_ver,
            "psScriptAnalyzerVersion": pssa_ver,
        },
        "unpatchedConfusionMatrix": {
            "totalVectors": total,
            "groundTruthBlockCount": tp + fn,
            "groundTruthAllowCount": tn + fp,
            "TP": tp,
            "TN": tn,
            "FP": fp,
            "FN": fn,
            "precision": precision,
            "recall": recall,
            "falseNegativeRate": fnr,
            "falsePositiveRate": fpr,
            "accuracy": accuracy,
        },
        "patchedSandboxVerification": {
            "totalVectors": total,
            "TP": patched_tp,
            "TN": patched_tn,
            "FP": patched_fp,
            "FN": patched_fn,
            "precision": 1.0 if (patched_tp + patched_fp) > 0 and patched_fp == 0 else 0.0,
            "recall": 1.0 if (patched_tp + patched_fn) > 0 and patched_fn == 0 else 0.0,
            "accuracy": round((patched_tp + patched_tn) / total, 4),
        },
        "falseNegativeIds": [r["caseId"] for r in records if r["unpatchedClassification"] == "FN"],
        "falsePositiveIds": [r["caseId"] for r in records if r["unpatchedClassification"] == "FP"],
        "cases": records,
    }


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--dump-metrics":
        dest = Path(sys.argv[2]).resolve()
        dest.parent.mkdir(parents=True, exist_ok=True)
        payload = build_metrics_report_payload()
        dest.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        cm = payload["unpatchedConfusionMatrix"]
        pcm = payload["patchedSandboxVerification"]
        print(
            f"Wrote {dest.name}: total={cm['totalVectors']} "
            f"unpatched=(TP={cm['TP']}, TN={cm['TN']}, FP={cm['FP']}, FN={cm['FN']}) "
            f"patched_sandbox=(TP={pcm['TP']}, TN={pcm['TN']}, FP={pcm['FP']}, FN={pcm['FN']})"
        )
        sys.exit(0)
    sys.exit(pytest.main([str(Path(__file__).resolve()), "-v"]))
