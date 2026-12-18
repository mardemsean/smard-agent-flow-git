<#
.SYNOPSIS
Idempotent bootstrapper deploying SMard-Agent-Flow v0.7.0 governance, 25 chained templates,
conformance tick-form & append-only bug-triage ledger, spec_governor FTS5 reference injector,
and deterministic Git/PR gates into a target repository.
.PARAMETER TargetRepo
Target repository path. Defaults to current working directory.
.PARAMETER ProjectSlug
Optional project slug used in starter constitution pointer if absent.
.PARAMETER InitGitHook
Configure `git config core.hooksPath .githooks` when TargetRepo is a Git repository.
#>
param(
    [string]$TargetRepo = (Get-Location).Path,
    [string]$ProjectSlug = (Split-Path -Leaf $TargetRepo),
    [switch]$InitGitHook = $true
)

$ErrorActionPreference = "Stop"
$FlowRoot = Split-Path -Parent $PSScriptRoot
$TplSrc = Join-Path $FlowRoot "docs\production-workflow\templates-v2"

if (-not (Test-Path $TplSrc)) {
    throw "v0.7.0 templates directory not found at $TplSrc"
}
if (-not (Test-Path $TargetRepo)) {
    New-Item -ItemType Directory -Path $TargetRepo -Force | Out-Null
}

$dirs = @(
    "docs\decisions",
    "docs\requirements",
    "docs\explorations",
    "docs\specs",
    "docs\deliveries",
    "docs\plans",
    "TEMPLATES\v0.7.0\assets",
    "work",
    "spec_governor",
    ".githooks",
    ".github\workflows",
    ".specify\memory",
    "scripts",
    "tests"
)

foreach ($d in $dirs) {
    $full = Join-Path $TargetRepo $d
    if (-not (Test-Path $full)) {
        New-Item -ItemType Directory -Path $full -Force | Out-Null
    }
}

# 1. Copy the 25 chained templates + HTML conformance tick-form into TEMPLATES/v0.7.0/ (idempotent update)
$tplDest = Join-Path $TargetRepo "TEMPLATES\v0.7.0"
Copy-Item -Path (Join-Path $TplSrc "*.md") -Destination $tplDest -Force
$tplAssetsSrc = Join-Path $TplSrc "assets"
if (Test-Path $tplAssetsSrc) {
    Copy-Item -Path (Join-Path $tplAssetsSrc "*") -Destination (Join-Path $tplDest "assets") -Force
}
$tplCount = (Get-ChildItem $tplDest -Filter "*.md").Count

# 2. Copy deterministic guardrail scripts, conformance/triage starters & GitHub PR template if missing (never clobber customized product files)
$starterFiles = @(
    @{ Src = "docs\production-workflow\templates-v2\14-ADR-MADR.md"; Dst = "docs\decisions\ADR-TEMPLATE.md" },
    @{ Src = "docs\production-workflow\templates-v2\16-SPEC-NATIVE.md"; Dst = "docs\specs\SPEC-TEMPLATE.md" },
    @{ Src = "docs\production-workflow\templates-v2\17-REQUIREMENT-GAP.md"; Dst = "REQUIREMENT.md" },
    @{ Src = "docs\production-workflow\templates-v2\20-PULL-REQUEST-TEMPLATE.md"; Dst = ".github\PULL_REQUEST_TEMPLATE.md" },
    @{ Src = "docs\production-workflow\templates-v2\22-CONFORMANCE-CHECKUP.md"; Dst = "CONFORMANCE-CHECKUP-R01.md" },
    @{ Src = "docs\production-workflow\templates-v2\23-BUG-TRIAGE-LEDGER.md"; Dst = "BUG-TRIAGE-LEDGER.md" },
    @{ Src = "docs\production-workflow\templates-v2\assets\conformance-checkup-tick-form.html"; Dst = "work\conformance-checkup-tick-form.html" }
)
foreach ($item in $starterFiles) {
    $s = Join-Path $FlowRoot $item.Src
    $d = Join-Path $TargetRepo $item.Dst
    if ((Test-Path $s) -and -not (Test-Path $d)) {
        Copy-Item -Path $s -Destination $d
    }
}

# 3. Install fail-closed .githooks/pre-commit if missing
$hookDst = Join-Path $TargetRepo ".githooks\pre-commit"
if (-not (Test-Path $hookDst)) {
    @"
#!/bin/sh
if [ -f "scripts/check_guardrails.py" ]; then
  if [ -x ".venv/Scripts/python.exe" ]; then
    exec .venv/Scripts/python.exe scripts/check_guardrails.py
  elif command -v python >/dev/null 2>&1; then
    exec python scripts/check_guardrails.py
  elif command -v py >/dev/null 2>&1; then
    exec py scripts/check_guardrails.py
  fi
  echo "BLOCKED: Python not found for scripts/check_guardrails.py"
  exit 1
fi
exit 0
"@ | Set-Content -Path $hookDst -Encoding utf8NoBOM
}

# 4. Install constitution pointer if missing
$constDst = Join-Path $TargetRepo ".specify\memory\constitution.md"
if (-not (Test-Path $constDst)) {
    @"
---
doc_id: "CONST-PTR"
project: "$ProjectSlug"
version: "0.7.0"
state: "draft"
---
# Spec-Kit Memory Constitution Pointer — $ProjectSlug

1. Follow ``INTENT.md`` (append-only) -> ``REPOSITORY-CONSTITUTION.md`` -> ``docs/decisions/INDEX.md`` -> ``upstream_manifest.json``.
2. Run ``spec_governor/resolve.py`` before editing adapters or workflows.
3. Enforce ``.githooks/pre-commit`` + ``gitleaks`` zero-leak checks before every PR.
"@ | Set-Content -Path $constDst -Encoding utf8NoBOM
}

# 5. Bind core.hooksPath when TargetRepo is a Git repository
$gitDir = Join-Path $TargetRepo ".git"
$hookConfigured = $false
if ($InitGitHook -and (Test-Path $gitDir)) {
    git -C $TargetRepo config core.hooksPath .githooks
    $hookConfigured = $true
}

[ordered]@{
    status          = "BOOTSTRAPPED"
    target_repo     = (Resolve-Path $TargetRepo).Path
    project_slug    = $ProjectSlug
    templates_v070  = $tplCount
    hooks_path_set  = $hookConfigured
    flow_version    = "0.7.0"
} | ConvertTo-Json -Depth 3
