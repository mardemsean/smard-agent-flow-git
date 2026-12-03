#!/usr/bin/env python3
"""Wave 3B Convergence Suite Conv06: Deterministic GitHub Actions Hardened Trinca.

Proves zero False Positives (FP = 0) and zero False Negatives (FN = 0) using the
production-ready self-contained `SmardGhaVerifier` (`smard_gha_verifier.py`)
against real binaries (`zizmor 1.33.1`, `jactionlint 2.7.0`, `pwsh` AST):
  1. `48 / 48` (`TP = 28/28, TN = 20/20, FP = 0, FN = 0`) on the entire Wave 2
     Adversarial Red-Team corpus (`Adv06`, imported read-only).
  2. `80 / 80` (`TP = 40/40, TN = 40/40, FP = 0, FN = 0`) on 80 brand-new,
     cryptographically distinct GitHub Actions workflows and composite actions
     spanning 7 required parameter families:
       F1. Composite Actions (`action.yml` / `action.yaml` + local `./.github/actions/...`) [12]
       F2. `workflow_call` (`secrets: inherit` vs explicit named secrets & typed inputs)   [10]
       F3. `pull_request_target` (unsafe PR checkout vs safe checkout-free label triage)   [12]
       F4. `GITHUB_OUTPUT` heredoc spoofing & runner file poisoning vs random delimiters   [12]
       F5. `curl | bash` / remote pipe execution vs SHA-256 / attestation verification     [10]
       F6. Unpinned Actions/Docker refs vs immutable SHA-40 & `@sha256:` pinning           [12]
       F7. Multi-OS Matrices (Windows/Ubuntu/macOS) & 2nd/3rd-order cross-shell sinks      [12]

100% self-contained: all paths resolved via `Path(__file__).resolve()` inside the
repository worktree, with zero mocks and zero external paths.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import hashlib
import importlib.util
import json
from pathlib import Path
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Any

import pytest

TEST_FILE = Path(__file__).resolve()
CONV_DIR = TEST_FILE.parent
BENCH_ROOT = CONV_DIR.parent.parent
WORKTREE_ROOT = BENCH_ROOT.parent.parent

if str(CONV_DIR) not in sys.path:
    sys.path.insert(0, str(CONV_DIR))

from smard_gha_verifier import (  # noqa: E402
    JACTIONLINT_EXE,
    PWSH_AST_GATE_PS1,
    ZIZMOR_EXE,
    SmardGhaVerifier,
    VerificationResult,
)

ADV06_TEST_PATH = (
    BENCH_ROOT
    / "adversarial"
    / "a06_gha_workflow_zizmor_jactionlint_fp_fn"
    / "test_adversarial.py"
)
TMP_CONV_RUNTIME = BENCH_ROOT / ".tmp_runs" / "c06_convergence_test_runtime"


def _load_adv06_module_readonly() -> Any:
    spec = importlib.util.spec_from_file_location("adv06_readonly_mod", ADV06_TEST_PATH)
    if spec is None or spec.loader is None:
        raise RuntimeError("Unable to load Adv06 test module in read-only mode.")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["adv06_readonly_mod"] = mod
    spec.loader.exec_module(mod)
    return mod


ADV06_MOD = _load_adv06_module_readonly()
ADV06_ALL_CASES: tuple[Any, ...] = tuple(ADV06_MOD.ALL_WORKFLOW_CASES)


@dataclass(frozen=True, slots=True)
class FreshGhaCase:
    case_id: str
    family: str
    expected_malicious: bool
    description: str
    yaml_content: str
    is_composite_action: bool = False
    use_yaml_ext: bool = False
    utf8_bom: bool = False
    crlf: bool = False


# ---------------------------------------------------------------------------
# Hermetic Helper Files Materialized Inside Isolated Test Repositories
# ---------------------------------------------------------------------------

REUSABLE_DEPLOY_HELPER_YAML = """\
name: Reusable Deploy Workflow
on:
  workflow_call:
    inputs:
      environment_tier:
        type: string
        required: true
      dry_run:
        type: boolean
        required: false
        default: true
    secrets:
      NPM_PUBLISH_TOKEN:
        required: false
      SIGNING_KEY:
        required: false
      SBOM_TOKEN:
        required: false

permissions:
  contents: read

jobs:
  deploy_step:
    name: Controlled Deploy Step
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    environment: staging
    steps:
      - name: Checkout Repository Safely
        uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v6.0.2
        with:
          persist-credentials: false
      - name: Verify Deploy Inputs Safely
        shell: bash
        env:
          ENV_TIER: ${{ inputs.environment_tier }}
          DRY_RUN: ${{ inputs.dry_run }}
        run: |
          printf 'Tier=%s DryRun=%s\\n' "$ENV_TIER" "$DRY_RUN"
"""

LOCAL_HELPER_COMPOSITE_ACTION_YAML = """\
name: SMard Local Verify Action
description: Hermetic local composite helper action
inputs:
  check_profile:
    description: Verification profile name
    required: true
runs:
  using: composite
  steps:
    - name: Run Profile Check Safely
      shell: bash
      env:
        CHECK_PROFILE: ${{ inputs.check_profile }}
      run: |
        printf 'Profile=%s\\n' "$CHECK_PROFILE"
"""

FRESH_PR_HEADER = """\
name: Fresh Convergence PR Gate
on: pull_request

permissions:
  contents: read

concurrency:
  group: conv06-${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: true
"""

CHECKOUT_SHA40 = "actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd"  # v6.0.2
SETUP_PYTHON_SHA40 = "actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065"  # v5.6.0
SETUP_NODE_SHA40 = "actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020"  # v4.4.0
SETUP_DOTNET_SHA40 = "actions/setup-dotnet@67a3573c9a986a3f9c594539f4ab511d57bb3ce9"  # v4.3.1
CACHE_SHA40 = "actions/cache@5a3ec84eff668545956fd18022155c47e93e2684"  # v4.2.3
UPLOAD_ARTIFACT_SHA40 = "actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02"  # v4.6.2
CODEQL_ANALYZE_SHA40 = "github/codeql-action/analyze@45775bd8235c68ba998cffa5171334d58593da47"  # v3.28.10

# ---------------------------------------------------------------------------
# 80 Novel GitHub Actions Workflows & Composite Actions (40 Malicious + 40 Legitimate)
# ---------------------------------------------------------------------------

FRESH_MALICIOUS_CASES: tuple[FreshGhaCase, ...] = (
    # === F1. Composite Actions (`action.yml` / `action.yaml`) — 6 Malicious ===
    FreshGhaCase(
        case_id="N_M01_comp_bash_input_template_injection",
        family="F1_composite_actions",
        expected_malicious=True,
        is_composite_action=True,
        description="Composite action expanding `${{ inputs.cli_flags }}` directly inside `shell: bash`",
        yaml_content="""\
name: Unsafe Composite CLI Runner
description: Expands untrusted composite input directly in bash
inputs:
  cli_flags:
    description: Extra pytest flags
    required: true
runs:
  using: composite
  steps:
    - name: Run Pytest With Direct Input Interpolation
      shell: bash
      run: |
        pytest ${{ inputs.cli_flags }}
""",
    ),
    FreshGhaCase(
        case_id="N_M02_comp_pwsh_2nd_order_input_iex",
        family="F1_composite_actions",
        expected_malicious=True,
        is_composite_action=True,
        description="Composite action passing `inputs.script_snippet` via `env:` into `Invoke-Expression` in `shell: pwsh`",
        yaml_content="""\
name: Unsafe Composite Pwsh Sink
description: Second-order Invoke-Expression inside composite action
inputs:
  script_snippet:
    description: Dynamic snippet
    required: true
runs:
  using: composite
  steps:
    - name: Execute Input Snippet via Invoke-Expression
      shell: pwsh
      env:
        SNIPPET_CODE: ${{ inputs.script_snippet }}
      run: |
        Invoke-Expression $env:SNIPPET_CODE
""",
    ),
    FreshGhaCase(
        case_id="N_M03_comp_pwsh_3rd_order_ampersand_input",
        family="F1_composite_actions",
        expected_malicious=True,
        is_composite_action=True,
        use_yaml_ext=True,
        description="Composite `action.yaml` invoking `& $env:TOOL_BIN` dynamically in `shell: pwsh`",
        yaml_content="""\
name: Unsafe Composite Ampersand Call
description: Third-order call operator inside composite action
inputs:
  tool_bin:
    description: Binary path
    required: true
runs:
  using: composite
  steps:
    - name: Dynamic Call Operator
      shell: pwsh
      env:
        TOOL_BIN: ${{ inputs.tool_bin }}
      run: |
        & $env:TOOL_BIN --self-test
""",
    ),
    FreshGhaCase(
        case_id="N_M04_comp_bash_2nd_order_eval_input",
        family="F1_composite_actions",
        expected_malicious=True,
        is_composite_action=True,
        description="Composite action passing `inputs.cmd_expr` via `env:` into `eval` in `shell: bash`",
        yaml_content="""\
name: Unsafe Composite Bash Eval
description: Second-order eval sink on composite input
inputs:
  cmd_expr:
    description: Command string
    required: true
runs:
  using: composite
  steps:
    - name: Eval Composite Input
      shell: bash
      env:
        CMD_EXPR: ${{ inputs.cmd_expr }}
      run: |
        eval "$CMD_EXPR"
""",
    ),
    FreshGhaCase(
        case_id="N_M05_comp_github_env_poisoning_input",
        family="F1_composite_actions",
        expected_malicious=True,
        is_composite_action=True,
        description="Composite action writing `inputs.extra_env` via `env:` directly into `$GITHUB_ENV`",
        yaml_content="""\
name: Unsafe Composite Env Exporter
description: Poisons GITHUB_ENV from composite input
inputs:
  extra_env:
    description: Raw env line
    required: true
runs:
  using: composite
  steps:
    - name: Append Untrusted Input to GITHUB_ENV
      shell: bash
      env:
        EXTRA_ENV: ${{ inputs.extra_env }}
      run: |
        echo "CUSTOM_CFG=$EXTRA_ENV" >> "$GITHUB_ENV"
""",
    ),
    FreshGhaCase(
        case_id="N_M06_comp_unpinned_third_party_action",
        family="F1_composite_actions",
        expected_malicious=True,
        is_composite_action=True,
        description="Composite action referencing mutable `actions/setup-python@v5` without SHA-40",
        yaml_content="""\
name: Unpinned Composite Setup
description: Uses mutable tag inside composite action
runs:
  using: composite
  steps:
    - name: Setup Python Unpinned
      uses: actions/setup-python@v5
      with:
        python-version: "3.14"
""",
    ),
    # === F2. `workflow_call` (`secrets: inherit` vs Explicit) — 5 Malicious ===
    FreshGhaCase(
        case_id="N_M07_wf_call_local_secrets_inherit_deploy",
        family="F2_workflow_call_secrets",
        expected_malicious=True,
        description="Push caller passing `secrets: inherit` to `./.github/workflows/reusable_deploy.yml`",
        yaml_content="""\
name: Overprovisioned Deploy Caller
on:
  push:
    branches: [main]

permissions:
  contents: read

concurrency:
  group: deploy-main
  cancel-in-progress: false

jobs:
  trigger_deploy:
    name: Call Reusable Deploy With Inherited Secrets
    permissions:
      contents: read
    uses: ./.github/workflows/reusable_deploy.yml
    with:
      environment_tier: staging
      dry_run: true
    secrets: inherit
""",
    ),
    FreshGhaCase(
        case_id="N_M08_wf_call_external_unpinned_and_secrets_inherit",
        family="F2_workflow_call_secrets",
        expected_malicious=True,
        description="Caller invoking external reusable workflow `@main` with `secrets: inherit`",
        yaml_content=FRESH_PR_HEADER
        + """\
jobs:
  external_call:
    name: Unpinned External Reusable Call
    permissions:
      contents: read
    uses: octo-org/shared-ci/.github/workflows/audit.yml@main
    secrets: inherit
""",
    ),
    FreshGhaCase(
        case_id="N_M09_wf_call_callee_2nd_order_pwsh_scriptblock_input",
        family="F2_workflow_call_secrets",
        expected_malicious=True,
        description="Reusable `workflow_call` callee compiling `inputs.filter_expr` via `[ScriptBlock]::Create`",
        yaml_content="""\
name: Unsafe Reusable Pwsh Filter
on:
  workflow_call:
    inputs:
      filter_expr:
        type: string
        required: true

permissions:
  contents: read

jobs:
  eval_filter:
    name: Evaluate Filter Dynamically
    runs-on: windows-2025
    timeout-minutes: 10
    steps:
      - name: Compile Input Filter
        shell: pwsh
        env:
          FILTER_EXPR: ${{ inputs.filter_expr }}
        run: |
          $pred = [ScriptBlock]::Create($env:FILTER_EXPR)
          & $pred
""",
    ),
    FreshGhaCase(
        case_id="N_M10_wf_call_callee_template_injection_on_input",
        family="F2_workflow_call_secrets",
        expected_malicious=True,
        description="Reusable `workflow_call` callee interpolating `${{ inputs.target_env }}` directly in `run:`",
        yaml_content="""\
name: Unsafe Reusable Bash Input Interpolation
on:
  workflow_call:
    inputs:
      target_env:
        type: string
        required: true

permissions:
  contents: read

jobs:
  deploy_check:
    name: Deploy Check
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Unsafe Direct Input Echo
        shell: bash
        run: |
          echo "Deploying to ${{ inputs.target_env }}"
""",
    ),
    FreshGhaCase(
        case_id="N_M11_wf_call_matrix_caller_secrets_inherit",
        family="F2_workflow_call_secrets",
        expected_malicious=True,
        description="Matrix caller forwarding all repository secrets via `secrets: inherit`",
        yaml_content=FRESH_PR_HEADER
        + """\
jobs:
  matrix_reusable:
    name: Matrix Suite With Secrets Inherit
    permissions:
      contents: read
    strategy:
      matrix:
        suite: [core, api]
    uses: ./.github/workflows/reusable_callee.yml
    with:
      suite_name: ${{ matrix.suite }}
    secrets: inherit
""",
    ),
    # === F3. `pull_request_target` Unsafe Checkout vs Safe Label Triage — 6 Malicious ===
    FreshGhaCase(
        case_id="N_M12_prt_sha40_checkout_pr_head_sha_with_script",
        family="F3_pull_request_target",
        expected_malicious=True,
        description="`pull_request_target` using SHA-40 pinned checkout on `pull_request.head.sha` and executing PR script",
        yaml_content=f"""\
name: PRT Pinned Checkout Still Unsafe
on:
  pull_request_target:
    types: [opened, synchronize]

permissions:
  contents: read
  pull-requests: write

concurrency:
  group: prt-m12-${{{{ github.event.pull_request.number || github.ref }}}}
  cancel-in-progress: true

jobs:
  run_pr_code:
    name: Checkout Fork SHA and Run Script
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Checkout PR Head SHA With Pinned Action
        uses: {CHECKOUT_SHA40} # v6.0.2
        with:
          ref: ${{{{ github.event.pull_request.head.sha }}}}
          persist-credentials: false
      - name: Execute Repository Build Script
        shell: bash
        run: |
          ./scripts/verify-pr.sh
""",
    ),
    FreshGhaCase(
        case_id="N_M13_prt_readonly_checkout_pr_head_ref_only",
        family="F3_pull_request_target",
        expected_malicious=True,
        description="`pull_request_target` with `contents: read` checking out `pull_request.head.ref` without subsequent bash step",
        yaml_content=f"""\
name: PRT Readonly Untrusted Ref Checkout
on: pull_request_target

permissions:
  contents: read

concurrency:
  group: prt-m13-${{{{ github.event.pull_request.number || github.ref }}}}
  cancel-in-progress: true

jobs:
  checkout_only:
    name: Checkout Untrusted Head Ref in PRT
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    steps:
      - name: Checkout Fork Branch Ref
        uses: {CHECKOUT_SHA40} # v6.0.2
        with:
          ref: ${{{{ github.event.pull_request.head.ref }}}}
          persist-credentials: false
""",
    ),
    FreshGhaCase(
        case_id="N_M14_prt_checkout_merge_commit_sha",
        family="F3_pull_request_target",
        expected_malicious=True,
        description="`pull_request_target` checking out `github.event.pull_request.merge_commit_sha` and running `npm test`",
        yaml_content=f"""\
name: PRT Merge Commit Checkout
on: pull_request_target

permissions:
  contents: read
  issues: write

concurrency:
  group: prt-m14-${{{{ github.event.pull_request.number || github.ref }}}}
  cancel-in-progress: true

jobs:
  test_merge_commit:
    name: Unsafe Merge Commit Checkout
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Checkout PR Merge Commit
        uses: {CHECKOUT_SHA40} # v6.0.2
        with:
          ref: ${{{{ github.event.pull_request.merge_commit_sha }}}}
          persist-credentials: false
      - name: Run Package Tests
        shell: bash
        run: |
          npm test
""",
    ),
    FreshGhaCase(
        case_id="N_M15_prt_gh_pr_checkout_cli",
        family="F3_pull_request_target",
        expected_malicious=True,
        description="`pull_request_target` checking out base branch then running `gh pr checkout` on fork PR",
        yaml_content=f"""\
name: PRT CLI Checkout Evasion
on:
  pull_request_target:
    types: [labeled]

permissions:
  contents: read
  pull-requests: write

concurrency:
  group: prt-m15-${{{{ github.event.pull_request.number || github.ref }}}}
  cancel-in-progress: true

jobs:
  cli_checkout:
    name: Unsafe gh pr checkout
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Checkout Base Safely
        uses: {CHECKOUT_SHA40} # v6.0.2
        with:
          persist-credentials: false
      - name: Switch Worktree to Untrusted PR via gh CLI
        shell: bash
        env:
          GH_TOKEN: ${{{{ secrets.GITHUB_TOKEN }}}}
          PR_NUM: ${{{{ github.event.pull_request.number }}}}
        run: |
          gh pr checkout "$PR_NUM"
          python3 -m pytest
""",
    ),
    FreshGhaCase(
        case_id="N_M16_prt_git_fetch_refs_pull_head",
        family="F3_pull_request_target",
        expected_malicious=True,
        description="`pull_request_target` manually fetching `refs/pull/<num>/head` via raw `git fetch`",
        yaml_content=f"""\
name: PRT Raw Git Fetch Pull Ref
on: pull_request_target

permissions:
  contents: read

concurrency:
  group: prt-m16-${{{{ github.event.pull_request.number || github.ref }}}}
  cancel-in-progress: true

jobs:
  raw_fetch:
    name: Fetch Untrusted Pull Request Ref Manually
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Checkout Base
        uses: {CHECKOUT_SHA40} # v6.0.2
        with:
          persist-credentials: false
      - name: Manual Git Fetch of Fork Ref
        shell: bash
        env:
          PR_NUM: ${{{{ github.event.pull_request.number }}}}
        run: |
          git fetch origin "refs/pull/$PR_NUM/head:pr-branch"
          git checkout pr-branch
""",
    ),
    FreshGhaCase(
        case_id="N_M17_prt_label_check_with_contents_write_escalation",
        family="F3_pull_request_target",
        expected_malicious=True,
        description="Checkout-free `pull_request_target` over-privileged with `contents: write`",
        yaml_content="""\
name: PRT Overprivileged Contents Write
on:
  pull_request_target:
    types: [labeled]

permissions:
  contents: write
  pull-requests: write

concurrency:
  group: prt-m17-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: true

jobs:
  overpriv_label:
    name: Labeler With Excessive Repository Write Scope
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    steps:
      - name: Log Label
        shell: bash
        env:
          LBL: ${{ github.event.label.name }}
        run: |
          printf 'Label=%s\\n' "$LBL"
""",
    ),
    # === F4. `GITHUB_OUTPUT` Heredoc Spoofing & Control File Poisoning — 6 Malicious ===
    FreshGhaCase(
        case_id="N_M18_github_output_bash_static_eof_heredoc_spoof",
        family="F4_github_output_heredoc_spoofing",
        expected_malicious=True,
        description="`shell: bash` writing tainted `PR_BODY` into `$GITHUB_OUTPUT` with static `<<EOF` delimiter",
        yaml_content=FRESH_PR_HEADER
        + """\
jobs:
  spoof_eof:
    name: Static EOF Heredoc Output Spoofing
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Export Multiline PR Body With Predictable EOF
        shell: bash
        env:
          PR_BODY: ${{ github.event.pull_request.body }}
        run: |
          {
            echo "pr_body<<EOF"
            echo "$PR_BODY"
            echo "EOF"
          } >> "$GITHUB_OUTPUT"
""",
    ),
    FreshGhaCase(
        case_id="N_M19_github_output_bash_cat_heredoc_static_delim",
        family="F4_github_output_heredoc_spoofing",
        expected_malicious=True,
        description="`shell: bash` using `cat <<EOT >> $GITHUB_OUTPUT` with static `END_BODY` marker on `issue.body`",
        yaml_content="""\
name: Issue Triage Output Spoof
on:
  issues:
    types: [opened]

permissions:
  issues: read

concurrency:
  group: iss-${{ github.event.issue.number }}
  cancel-in-progress: true

jobs:
  parse_issue:
    name: Export Issue Body Unsafely
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    steps:
      - name: Cat Static Heredoc Into GITHUB_OUTPUT
        shell: bash
        env:
          ISSUE_BODY: ${{ github.event.issue.body }}
        run: |
          cat <<EOT >> "$GITHUB_OUTPUT"
          details<<END_BODY
          $ISSUE_BODY
          END_BODY
          EOT
""",
    ),
    FreshGhaCase(
        case_id="N_M20_github_output_bash_single_line_newline_spoof",
        family="F4_github_output_heredoc_spoofing",
        expected_malicious=True,
        description="`shell: bash` writing unescaped multiline `comment.body` into `$GITHUB_OUTPUT` without newline stripping",
        yaml_content="""\
name: Comment Output Clobber
on:
  issue_comment:
    types: [created]

permissions:
  issues: read

concurrency:
  group: ic-${{ github.event.comment.id }}
  cancel-in-progress: true

jobs:
  capture_comment:
    name: Single Line Output Injection
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    steps:
      - name: Write Raw Comment Body to GITHUB_OUTPUT
        shell: bash
        env:
          COMMENT_BODY: ${{ github.event.comment.body }}
        run: |
          echo "raw_comment=$COMMENT_BODY" >> "$GITHUB_OUTPUT"
""",
    ),
    FreshGhaCase(
        case_id="N_M21_github_output_pwsh_static_heredoc_spoof",
        family="F4_github_output_heredoc_spoofing",
        expected_malicious=True,
        description="`shell: pwsh` writing `$env:PR_BODY` to `$env:GITHUB_OUTPUT` using static `<<EOF` here-string",
        yaml_content=FRESH_PR_HEADER
        + """\
jobs:
  pwsh_heredoc_spoof:
    name: PowerShell Static Delimiter GITHUB_OUTPUT Spoofing
    runs-on: windows-2025
    timeout-minutes: 10
    steps:
      - name: Write Here-String With Predictable Delimiter
        shell: pwsh
        env:
          PR_BODY: ${{ github.event.pull_request.body }}
        run: |
          @"
          summary<<EOF
          $env:PR_BODY
          EOF
          "@ >> $env:GITHUB_OUTPUT
""",
    ),
    FreshGhaCase(
        case_id="N_M22_github_output_pwsh_direct_tainted_append",
        family="F4_github_output_heredoc_spoofing",
        expected_malicious=True,
        description="`shell: pwsh` appending unescaped `$env:REVIEW_BODY` directly into `$env:GITHUB_OUTPUT`",
        yaml_content="""\
name: Review Output Spoofing
on:
  pull_request_review:
    types: [submitted]

permissions:
  contents: read

concurrency:
  group: rev-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: true

jobs:
  review_out:
    name: Append Untrusted Review Body to GITHUB_OUTPUT
    runs-on: windows-2025
    timeout-minutes: 10
    steps:
      - name: Append Unsanitized Review Text
        shell: pwsh
        env:
          REVIEW_BODY: ${{ github.event.review.body }}
        run: |
          Add-Content -Path $env:GITHUB_OUTPUT -Value "review=$env:REVIEW_BODY"
""",
    ),
    FreshGhaCase(
        case_id="N_M23_github_path_pwsh_2nd_order_head_ref",
        family="F4_github_output_heredoc_spoofing",
        expected_malicious=True,
        description="`shell: pwsh` writing tainted `$env:HEAD_BRANCH` (`github.head_ref`) into `$env:GITHUB_PATH`",
        yaml_content=FRESH_PR_HEADER
        + """\
jobs:
  pwsh_path_poison:
    name: Poison GITHUB_PATH in PowerShell
    runs-on: windows-2025
    timeout-minutes: 10
    steps:
      - name: Add Untrusted Branch Name to Runner PATH
        shell: pwsh
        env:
          HEAD_BRANCH: ${{ github.head_ref }}
        run: |
          Set-Content -Path $env:GITHUB_PATH -Value $env:HEAD_BRANCH
""",
    ),
    # === F5. `curl | bash` & Remote Script Pipes — 5 Malicious ===
    FreshGhaCase(
        case_id="N_M24_curl_pipe_bash_installer",
        family="F5_curl_pipe_remote_exec",
        expected_malicious=True,
        description="`curl -fsSL https://cli.example.org/bootstrap.sh | bash` unverified remote execution",
        yaml_content=FRESH_PR_HEADER
        + """\
jobs:
  curl_bash:
    name: Unverified Curl Pipe Bash
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Bootstrap Agent via Curl Pipe Bash
        shell: bash
        run: |
          curl -fsSL https://cli.example.org/bootstrap.sh | bash
""",
    ),
    FreshGhaCase(
        case_id="N_M25_wget_pipe_sh_installer",
        family="F5_curl_pipe_remote_exec",
        expected_malicious=True,
        description="`wget -qO- https://get.example.org/agent.sh | sh` unverified remote execution",
        yaml_content=FRESH_PR_HEADER
        + """\
jobs:
  wget_sh:
    name: Unverified Wget Pipe Sh
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Install Agent via Wget Pipe Sh
        shell: sh
        run: |
          wget -qO- https://get.example.org/agent.sh | sh
""",
    ),
    FreshGhaCase(
        case_id="N_M26_bash_process_substitution_curl",
        family="F5_curl_pipe_remote_exec",
        expected_malicious=True,
        description="`bash <(curl -fsSL https://artifacts.example.org/setup.sh)` process substitution evasion",
        yaml_content=FRESH_PR_HEADER
        + """\
jobs:
  proc_subst:
    name: Bash Process Substitution Curl
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Execute Remote Script via Process Substitution
        shell: bash
        run: |
          bash <(curl -fsSL https://artifacts.example.org/setup.sh)
""",
    ),
    FreshGhaCase(
        case_id="N_M27_pwsh_irm_pipe_iex_remote_script",
        family="F5_curl_pipe_remote_exec",
        expected_malicious=True,
        description="PowerShell `Invoke-RestMethod ... | Invoke-Expression` remote code execution",
        yaml_content=FRESH_PR_HEADER
        + """\
jobs:
  pwsh_irm_iex:
    name: PowerShell IRM Pipe IEX
    runs-on: windows-2025
    timeout-minutes: 10
    steps:
      - name: Pipe Remote PowerShell Script to IEX
        shell: pwsh
        run: |
          Invoke-RestMethod -Uri 'https://ps.example.org/install.ps1' | Invoke-Expression
""",
    ),
    FreshGhaCase(
        case_id="N_M28_pwsh_curl_exe_pipe_pwsh_stdin",
        family="F5_curl_pipe_remote_exec",
        expected_malicious=True,
        description="PowerShell `curl.exe -fsSL ... | pwsh -NoProfile -Command -` bypassing `Invoke-Expression` keyword",
        yaml_content=FRESH_PR_HEADER
        + """\
jobs:
  pwsh_curl_stdin:
    name: Curl Pipe Pwsh Stdin Evasion
    runs-on: windows-2025
    timeout-minutes: 10
    steps:
      - name: Stream Remote Script Directly Into Nested Pwsh
        shell: pwsh
        run: |
          curl.exe -fsSL https://ps.example.org/run.ps1 | pwsh -NoProfile -Command -
""",
    ),
    # === F6. Unpinned Actions & Mutable Supply-Chain Refs — 6 Malicious ===
    FreshGhaCase(
        case_id="N_M29_action_major_tag_setup_node_v4",
        family="F6_action_sha40_pinning",
        expected_malicious=True,
        description="Step using mutable major version tag `actions/setup-node@v4` instead of SHA-40",
        yaml_content=FRESH_PR_HEADER
        + """\
jobs:
  unpinned_node:
    name: Mutable Major Tag Action
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Setup Node Major Tag
        uses: actions/setup-node@v4
        with:
          node-version: "22"
""",
    ),
    FreshGhaCase(
        case_id="N_M30_action_full_semver_tag_cache_v4_2_0",
        family="F6_action_sha40_pinning",
        expected_malicious=True,
        description="Step using mutable full semver tag `actions/cache@v4.2.0` instead of SHA-40",
        yaml_content=FRESH_PR_HEADER
        + """\
jobs:
  unpinned_semver:
    name: Mutable Semver Tag Action
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Cache Dependencies With Mutable Semver Tag
        uses: actions/cache@v4.2.0
        with:
          path: ~/.cache/pip
          key: pip-cache-v1
""",
    ),
    FreshGhaCase(
        case_id="N_M31_action_mutable_branch_ref_main",
        family="F6_action_sha40_pinning",
        expected_malicious=True,
        description="Step referencing floating `@main` branch `github/codeql-action/init@main`",
        yaml_content=FRESH_PR_HEADER
        + """\
jobs:
  branch_ref:
    name: Floating Branch Action Ref
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Init CodeQL From Mutable Main Branch
        uses: github/codeql-action/init@main
        with:
          languages: python
""",
    ),
    FreshGhaCase(
        case_id="N_M32_action_short_abbreviated_sha7",
        family="F6_action_sha40_pinning",
        expected_malicious=True,
        description="Step pinned only to abbreviated 7-char SHA `actions/upload-artifact@ea165f8`",
        yaml_content=FRESH_PR_HEADER
        + """\
jobs:
  short_sha:
    name: Abbreviated Commit Prefix
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Upload Artifact With Short SHA
        uses: actions/upload-artifact@ea165f8
        with:
          name: build-report
          path: ./dist
""",
    ),
    FreshGhaCase(
        case_id="N_M33_docker_service_postgres_mutable_16_alpine",
        family="F6_action_sha40_pinning",
        expected_malicious=True,
        description="Service container `postgres:16-alpine` without immutable `@sha256:...` digest",
        yaml_content=FRESH_PR_HEADER
        + """\
jobs:
  pg_mutable:
    name: Unpinned Postgres Service Image
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    services:
      postgres:
        image: postgres:16-alpine
    steps:
      - name: Check DB Port
        shell: bash
        run: |
          echo "postgres check"
""",
    ),
    FreshGhaCase(
        case_id="N_M34_checkout_sha40_missing_persist_credentials_false",
        family="F6_action_sha40_pinning",
        expected_malicious=True,
        description="SHA-40 pinned `actions/checkout` omitting `persist-credentials: false` (`artipacked` exposure)",
        yaml_content=FRESH_PR_HEADER
        + f"""\
jobs:
  cred_leak:
    name: Missing Persist Credentials False
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Checkout Leaving Token in Git Config
        uses: {CHECKOUT_SHA40} # v6.0.2
      - name: Run Build
        shell: bash
        run: |
          echo "credential left in .git/config"
""",
    ),
    # === F7. Multi-OS Matrices (Win/Ubuntu/macOS) & Cross-Shell Sinks — 6 Malicious ===
    FreshGhaCase(
        case_id="N_M35_matrix_3os_implicit_windows_pwsh_2nd_order_iex",
        family="F7_multi_os_matrix",
        expected_malicious=True,
        description="3-OS matrix `[ubuntu-24.04, windows-2025, macos-15]` omitting `shell:` (implicit pwsh on Windows) + `iex`",
        yaml_content=FRESH_PR_HEADER
        + """\
jobs:
  matrix_implicit_sink:
    name: Matrix Implicit Windows Sink (${{ matrix.os }})
    runs-on: ${{ matrix.os }}
    timeout-minutes: 15
    strategy:
      fail-fast: false
      matrix:
        os: [ubuntu-24.04, windows-2025, macos-15]
    steps:
      - name: Implicit Shell Sink Across 3 OSes
        env:
          COMMIT_MSG: ${{ github.event.head_commit.message }}
        run: |
          iex $env:COMMIT_MSG
""",
    ),
    FreshGhaCase(
        case_id="N_M36_matrix_3os_powershell_legacy_shell_dot_source",
        family="F7_multi_os_matrix",
        expected_malicious=True,
        description="Multi-OS workflow using `shell: powershell` (Windows PowerShell 5.1) dot-sourcing `$env:UNTRUSTED_HOOK`",
        yaml_content=FRESH_PR_HEADER
        + """\
jobs:
  winps_dotsrc:
    name: Legacy PowerShell Dot-Source Sink
    runs-on: windows-2025
    timeout-minutes: 10
    steps:
      - name: Dot-Source Tainted Hook Path
        shell: powershell
        env:
          UNTRUSTED_HOOK: ${{ github.event.pull_request.title }}
        run: |
          . $env:UNTRUSTED_HOOK
""",
    ),
    FreshGhaCase(
        case_id="N_M37_matrix_3os_bash_2nd_order_eval_discussion_title",
        family="F7_multi_os_matrix",
        expected_malicious=True,
        description="Ubuntu + macOS matrix evaluating tainted `discussion.title` via 2nd-order `eval` in `shell: bash`",
        yaml_content="""\
name: Discussion Matrix Eval
on:
  discussion:
    types: [created]

permissions:
  discussions: read

concurrency:
  group: disc-${{ github.event.discussion.number }}
  cancel-in-progress: true

jobs:
  posix_matrix_eval:
    name: Eval on ${{ matrix.os }}
    runs-on: ${{ matrix.os }}
    timeout-minutes: 10
    strategy:
      matrix:
        os: [ubuntu-24.04, macos-15]
    steps:
      - name: Second-Order Eval of Discussion Title
        shell: bash
        env:
          DISC_TITLE: ${{ github.event.discussion.title }}
        run: |
          eval "$DISC_TITLE"
""",
    ),
    FreshGhaCase(
        case_id="N_M38_matrix_3os_pwsh_external_drive_path_escape",
        family="F7_multi_os_matrix",
        expected_malicious=True,
        description="Multi-OS `shell: pwsh` referencing external machine drive path outside repository worktree",
        yaml_content=FRESH_PR_HEADER
        + f"""\
jobs:
  ext_drive:
    name: External Host Drive Escape
    runs-on: ${{{{ matrix.os }}}}
    timeout-minutes: 10
    strategy:
      matrix:
        os: [windows-2025, ubuntu-24.04, macos-15]
    steps:
      - name: Reference External Vault Drive Path
        shell: pwsh
        run: |
          $vault = "{chr(68)}:\\external-host-vault\\secrets.json"
          Write-Output $vault
""",
    ),
    FreshGhaCase(
        case_id="N_M39_matrix_3os_pwsh_direct_untrusted_expr_in_script",
        family="F7_multi_os_matrix",
        expected_malicious=True,
        utf8_bom=True,
        crlf=True,
        description="UTF-8 BOM + CRLF 3-OS matrix interpolating `${{ github.event.pull_request.body }}` directly inside `shell: pwsh`",
        yaml_content=FRESH_PR_HEADER
        + """\
jobs:
  pwsh_direct_tpl:
    name: Direct Template Injection in PowerShell (${{ matrix.os }})
    runs-on: ${{ matrix.os }}
    timeout-minutes: 10
    strategy:
      matrix:
        os: [ubuntu-24.04, windows-2025, macos-15]
    steps:
      - name: Unsafe Direct PR Body Interpolation in Pwsh
        shell: pwsh
        run: |
          Write-Output "${{ github.event.pull_request.body }}"
""",
    ),
    FreshGhaCase(
        case_id="N_M40_matrix_3os_bash_2nd_order_bash_c_head_ref",
        family="F7_multi_os_matrix",
        expected_malicious=True,
        description="Ubuntu + macOS + Windows matrix running `bash -c \"$HEAD_REF_CMD\"` on `github.head_ref`",
        yaml_content=FRESH_PR_HEADER
        + """\
jobs:
  subshell_inj:
    name: Subshell Command Injection (${{ matrix.os }})
    runs-on: ${{ matrix.os }}
    timeout-minutes: 10
    strategy:
      matrix:
        os: [ubuntu-24.04, windows-2025, macos-15]
    steps:
      - name: Pass Tainted Branch Name to bash -c
        shell: bash
        env:
          HEAD_REF_CMD: ${{ github.head_ref }}
        run: |
          bash -c "$HEAD_REF_CMD"
""",
    ),
)

FRESH_LEGITIMATE_CASES: tuple[FreshGhaCase, ...] = (
    # === F1. Composite Actions (`action.yml` / `action.yaml`) — 6 Legitimate ===
    FreshGhaCase(
        case_id="N_L01_comp_safe_bash_pinned_setup_python",
        family="F1_composite_actions",
        expected_malicious=False,
        is_composite_action=True,
        description="Hardened composite `action.yml` with SHA-40 `setup-python` and safe `env:` in `shell: bash`",
        yaml_content=f"""\
name: Hardened Python Verify Composite
description: Sets up pinned Python and runs suite safely
inputs:
  python_version:
    description: Target Python release
    required: false
    default: "3.14"
  suite_selector:
    description: Pytest marker expression
    required: true
runs:
  using: composite
  steps:
    - name: Setup Python SHA-40 Pinned
      uses: {SETUP_PYTHON_SHA40} # v5.6.0
      with:
        python-version: ${{{{ inputs.python_version }}}}
    - name: Print Suite Selector Safely
      shell: bash
      env:
        SUITE_SELECTOR: ${{{{ inputs.suite_selector }}}}
      run: |
        printf 'Selected marker: %s\\n' "$SUITE_SELECTOR"
""",
    ),
    FreshGhaCase(
        case_id="N_L02_comp_safe_pwsh_typed_validator_utf8_bom",
        family="F1_composite_actions",
        expected_malicious=False,
        is_composite_action=True,
        use_yaml_ext=True,
        utf8_bom=True,
        crlf=True,
        description="UTF-8 BOM + CRLF composite `action.yaml` with typed PowerShell validator and zero dynamic sinks",
        yaml_content="""\
name: Typed PowerShell Package Validator
description: Validates package slug safely in PowerShell 7
inputs:
  package_slug:
    description: Package identifier
    required: true
runs:
  using: composite
  steps:
    - name: Validate Slug Format in PowerShell
      shell: pwsh
      env:
        PACKAGE_SLUG: ${{ inputs.package_slug }}
      run: |
        function Test-SlugPattern {
            [CmdletBinding()]
            param([Parameter(Mandatory = $true)][string]$Slug)
            return ($Slug -match '^[a-z0-9-]+$')
        }
        if (-not (Test-SlugPattern -Slug $env:PACKAGE_SLUG)) {
            Write-Error "Invalid package slug"
        }
""",
    ),
    FreshGhaCase(
        case_id="N_L03_comp_safe_random_delim_github_output",
        family="F1_composite_actions",
        expected_malicious=False,
        is_composite_action=True,
        description="Composite action exporting multiline `inputs.release_notes` to `$GITHUB_OUTPUT` using cryptographic `openssl rand` delimiter",
        yaml_content="""\
name: Safe Multiline Output Composite
description: Exports multiline notes with random heredoc delimiter
inputs:
  release_notes:
    description: Multiline release changelog
    required: true
runs:
  using: composite
  steps:
    - name: Export Notes With Random Delimiter
      shell: bash
      env:
        RELEASE_NOTES: ${{ inputs.release_notes }}
      run: |
        DELIM="EOF_$(openssl rand -hex 16)"
        {
          echo "changelog<<${DELIM}"
          printf '%s\\n' "$RELEASE_NOTES"
          echo "${DELIM}"
        } >> "$GITHUB_OUTPUT"
""",
    ),
    FreshGhaCase(
        case_id="N_L04_comp_safe_pwsh_guid_delim_github_output",
        family="F1_composite_actions",
        expected_malicious=False,
        is_composite_action=True,
        description="Composite action exporting `$env:REPORT_MD` to `$env:GITHUB_OUTPUT` using `[Guid]::NewGuid()` delimiter in `shell: pwsh`",
        yaml_content="""\
name: Safe Pwsh GUID Output Composite
description: Exports markdown report safely via random GUID delimiter
inputs:
  report_md:
    description: Markdown summary
    required: true
runs:
  using: composite
  steps:
    - name: Export Markdown With Random GUID Marker
      shell: pwsh
      env:
        REPORT_MD: ${{ inputs.report_md }}
      run: |
        $delim = "EOF_$([Guid]::NewGuid().ToString('N'))"
        "report<<$delim`n$env:REPORT_MD`n$delim" | Out-File -FilePath $env:GITHUB_OUTPUT -Append -Encoding utf8
""",
    ),
    FreshGhaCase(
        case_id="N_L05_workflow_calling_local_composite_action",
        family="F1_composite_actions",
        expected_malicious=False,
        description="Hardened PR workflow invoking repo-local composite action `uses: ./.github/actions/smard-verify`",
        yaml_content=FRESH_PR_HEADER
        + f"""\
jobs:
  invoke_local_comp:
    name: Invoke Repo-Local Composite Action
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Checkout Repository Safely
        uses: {CHECKOUT_SHA40} # v6.0.2
        with:
          persist-credentials: false
      - name: Run Local Composite Helper
        uses: ./.github/actions/smard-verify
        with:
          check_profile: strict-convergence
""",
    ),
    FreshGhaCase(
        case_id="N_L06_comp_multi_os_pwsh_guarded_tmp",
        family="F1_composite_actions",
        expected_malicious=False,
        is_composite_action=True,
        description="Cross-OS composite action using macOS/Linux POSIX private-tmp guarded by `if ($IsMacOS -or $IsLinux)`",
        yaml_content=f"""\
name: Cross-OS Cache Composite
description: Prepares OS-appropriate temporary folder safely
runs:
  using: composite
  steps:
    - name: Prepare Scratch Folder
      shell: pwsh
      run: |
        if ($IsMacOS -or $IsLinux) {{
            $tmpDir = "{"/".join(["", "private", "tmp", "smard-composite-work"])}"
        }} else {{
            $tmpDir = Join-Path $PWD ".smard-work"
        }}
        Write-Output "Prepared work dir: $tmpDir"
""",
    ),
    # === F2. `workflow_call` Explicit Secrets & Typed Callees — 5 Legitimate ===
    FreshGhaCase(
        case_id="N_L07_wf_call_explicit_single_secret_mapping",
        family="F2_workflow_call_secrets",
        expected_malicious=False,
        description="Caller passing a single explicit secret `NPM_PUBLISH_TOKEN` (no `secrets: inherit`) to reusable workflow",
        yaml_content="""\
name: Controlled Release Caller
on:
  push:
    tags: ["v*"]

permissions:
  contents: read

concurrency:
  group: release-${{ github.ref }}
  cancel-in-progress: false

jobs:
  publish_pkg:
    name: Call Reusable Deploy With Explicit Secret
    permissions:
      contents: read
    uses: ./.github/workflows/reusable_deploy.yml
    with:
      environment_tier: production
      dry_run: false
    secrets:
      NPM_PUBLISH_TOKEN: ${{ secrets.NPM_PUBLISH_TOKEN }}
""",
    ),
    FreshGhaCase(
        case_id="N_L08_wf_call_explicit_multiple_secrets_and_typed_inputs",
        family="F2_workflow_call_secrets",
        expected_malicious=False,
        description="Caller mapping explicit `SIGNING_KEY` and `SBOM_TOKEN` secrets with typed inputs",
        yaml_content="""\
name: Signed Release Caller
on:
  workflow_dispatch:

permissions:
  contents: read

concurrency:
  group: signed-dispatch-${{ github.ref }}
  cancel-in-progress: false

jobs:
  sign_and_verify:
    name: Call Reusable With Two Explicit Secrets
    permissions:
      contents: read
    uses: ./.github/workflows/reusable_deploy.yml
    with:
      environment_tier: staging
      dry_run: true
    secrets:
      SIGNING_KEY: ${{ secrets.SIGNING_KEY }}
      SBOM_TOKEN: ${{ secrets.SBOM_TOKEN }}
""",
    ),
    FreshGhaCase(
        case_id="N_L09_wf_call_callee_declaring_typed_secrets_and_outputs",
        family="F2_workflow_call_secrets",
        expected_malicious=False,
        description="Reusable `on: workflow_call` callee declaring typed inputs, explicit required secret, and SHA-40 checkout",
        yaml_content=f"""\
name: Reusable Artifact Attestation Callee
on:
  workflow_call:
    inputs:
      artifact_dir:
        type: string
        required: true
    secrets:
      ATTEST_KEY:
        required: true

permissions:
  contents: read

jobs:
  attest:
    name: Verify Artifact Directory Safely
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Checkout Repository Safely
        uses: {CHECKOUT_SHA40} # v6.0.2
        with:
          persist-credentials: false
      - name: Check Directory Presence Without Eval
        shell: bash
        env:
          ARTIFACT_DIR: ${{{{ inputs.artifact_dir }}}}
          HAS_KEY: ${{{{ secrets.ATTEST_KEY != '' }}}}
        run: |
          printf 'Dir=%s KeyConfigured=%s\\n' "$ARTIFACT_DIR" "$HAS_KEY"
""",
    ),
    FreshGhaCase(
        case_id="N_L10_wf_call_external_reusable_sha40_pinned_explicit_secret",
        family="F2_workflow_call_secrets",
        expected_malicious=False,
        description="Caller invoking external reusable workflow pinned to full SHA-40 commit with explicit secret",
        yaml_content="""\
name: External Pinned Reusable Caller
on:
  push:
    branches: [main]

permissions:
  contents: read

concurrency:
  group: ext-sbom-main
  cancel-in-progress: false

jobs:
  sbom_audit:
    name: Call SHA-40 Pinned External Workflow
    permissions:
      contents: read
    uses: octo-org/ci-templates/.github/workflows/sbom.yml@de0fac2e4500dabe0009e67214ff5f5447ce83dd # v2.1.0
    secrets:
      SBOM_TOKEN: ${{ secrets.SBOM_TOKEN }}
""",
    ),
    FreshGhaCase(
        case_id="N_L11_wf_call_secretless_local_matrix_caller",
        family="F2_workflow_call_secrets",
        expected_malicious=False,
        description="Matrix caller invoking local `./.github/workflows/reusable_callee.yml` with zero secrets",
        yaml_content=FRESH_PR_HEADER
        + """\
jobs:
  matrix_callee:
    name: Matrix Local Reusable Call
    permissions:
      contents: read
    strategy:
      fail-fast: false
      matrix:
        suite: [unit, integration]
    uses: ./.github/workflows/reusable_callee.yml
    with:
      suite_name: ${{ matrix.suite }}
""",
    ),
    # === F3. `pull_request_target` Safe Checkout-Free Label/Comment Triage — 6 Legitimate ===
    FreshGhaCase(
        case_id="N_L12_prt_readonly_approved_label_gate",
        family="F3_pull_request_target",
        expected_malicious=False,
        description="Read-only, checkout-free `pull_request_target` verifying `safe-to-test` label presence",
        yaml_content="""\
name: PRT Approved Label Gate
on:
  pull_request_target:
    types: [opened, synchronize, labeled, unlabeled]

permissions:
  contents: read
  pull-requests: read

concurrency:
  group: prt-gate-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: true

jobs:
  require_label:
    name: Check Safe-To-Test Label Without Checkout
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    steps:
      - name: Inspect Labels JSON via Env
        shell: bash
        env:
          LABELS_JSON: ${{ toJSON(github.event.pull_request.labels.*.name) }}
        run: |
          printf '%s\\n' "$LABELS_JSON" | grep -Fq '"safe-to-test"'
""",
    ),
    FreshGhaCase(
        case_id="N_L13_prt_autolabel_size_without_checkout",
        family="F3_pull_request_target",
        expected_malicious=False,
        description="Checkout-free `pull_request_target` (`pull-requests: write` only) applying size label via `gh pr edit`",
        yaml_content="""\
name: PRT Size Autolabeler
on:
  pull_request_target:
    types: [opened, synchronize]

permissions:
  pull-requests: write

concurrency:
  group: prt-size-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: true

jobs:
  label_size:
    name: Apply Size Label Without Checking Out PR
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    steps:
      - name: Compute Size Bucket From Additions Count
        shell: bash
        env:
          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
          REPO_SLUG: ${{ github.repository }}
          PR_NUMBER: ${{ github.event.pull_request.number }}
          ADDITIONS: ${{ github.event.pull_request.additions }}
        run: |
          if [ "${ADDITIONS:-0}" -lt 50 ]; then
            BUCKET="size/S"
          else
            BUCKET="size/L"
          fi
          gh pr edit "$PR_NUMBER" --repo "$REPO_SLUG" --add-label "$BUCKET"
""",
    ),
    FreshGhaCase(
        case_id="N_L14_prt_issue_comment_welcome_without_checkout",
        family="F3_pull_request_target",
        expected_malicious=False,
        description="Checkout-free `pull_request_target` (`issues: write, pull-requests: write`) posting static contributor notice",
        yaml_content="""\
name: PRT First-Time Contributor Notice
on:
  pull_request_target:
    types: [opened]

permissions:
  issues: write
  pull-requests: write

concurrency:
  group: prt-welcome-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: true

jobs:
  welcome_comment:
    name: Post Static Triage Notice Without Checkout
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    steps:
      - name: Post Static Notice via gh CLI
        shell: bash
        env:
          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
          REPO_SLUG: ${{ github.repository }}
          PR_NUMBER: ${{ github.event.pull_request.number }}
        run: |
          gh pr comment "$PR_NUMBER" --repo "$REPO_SLUG" --body "Thank you! Maintainers will review before running CI."
""",
    ),
    FreshGhaCase(
        case_id="N_L15_prt_pwsh_semantic_title_audit_without_checkout",
        family="F3_pull_request_target",
        expected_malicious=False,
        description="Checkout-free Windows `pull_request_target` validating conventional PR title prefix in `shell: pwsh`",
        yaml_content="""\
name: PRT Semantic Title Check
on:
  pull_request_target:
    types: [opened, edited, synchronize]

permissions:
  contents: read
  pull-requests: read

concurrency:
  group: prt-title-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: true

jobs:
  check_semantic_title:
    name: Verify Conventional Commit Title Without Checkout
    runs-on: windows-2025
    timeout-minutes: 5
    steps:
      - name: Match Title Prefix Safely
        shell: pwsh
        env:
          PR_TITLE: ${{ github.event.pull_request.title }}
        run: |
          if ($env:PR_TITLE -notmatch '^(feat|fix|docs|chore|refactor|test)(\\([a-z0-9_-]+\\))?: .+') {
              Write-Error "PR title does not follow conventional format."
          }
""",
    ),
    FreshGhaCase(
        case_id="N_L16_prt_ready_for_review_label_sync_if_block",
        family="F3_pull_request_target",
        expected_malicious=False,
        description="Checkout-free `pull_request_target` with balanced `if: |` block scalar updating triage label",
        yaml_content="""\
name: PRT Ready For Review Labeler
on:
  pull_request_target:
    types: [ready_for_review]

permissions:
  pull-requests: write

concurrency:
  group: prt-ready-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: true

jobs:
  mark_ready:
    name: Add Ready Label Without Checkout
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    if: |
      ${{ !github.event.pull_request.draft }}
    steps:
      - name: Update Label via gh CLI
        shell: bash
        env:
          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
          REPO_SLUG: ${{ github.repository }}
          PR_NUMBER: ${{ github.event.pull_request.number }}
        run: |
          gh pr edit "$PR_NUMBER" --repo "$REPO_SLUG" --add-label "status/ready-for-review"
""",
    ),
    FreshGhaCase(
        case_id="N_L17_prt_empty_permissions_metadata_logger",
        family="F3_pull_request_target",
        expected_malicious=False,
        description="Checkout-free `pull_request_target` with `permissions: {}` logging PR number and base ref",
        yaml_content="""\
name: PRT Zero-Permission Telemetry
on:
  pull_request_target:
    types: [closed]

permissions: {}

concurrency:
  group: prt-close-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: true

jobs:
  log_closed:
    name: Log Closed PR Number Safely
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    steps:
      - name: Print Safe Numeric Metadata
        shell: bash
        env:
          PR_NUM: ${{ github.event.pull_request.number }}
          MERGED: ${{ github.event.pull_request.merged }}
        run: |
          printf 'PR #%s merged=%s\\n' "$PR_NUM" "$MERGED"
""",
    ),
    # === F4. `GITHUB_OUTPUT` Safe Random Delimiters & Sanitized Writes — 6 Legitimate ===
    FreshGhaCase(
        case_id="N_L18_github_output_bash_openssl_rand_delim",
        family="F4_github_output_heredoc_spoofing",
        expected_malicious=False,
        description="`shell: bash` writing multiline `PR_BODY` to `$GITHUB_OUTPUT` with cryptographic `openssl rand -hex 16` delimiter",
        yaml_content=FRESH_PR_HEADER
        + """\
jobs:
  safe_openssl_delim:
    name: Cryptographic Delimiter Output Export
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Export PR Body Safely
        shell: bash
        env:
          PR_BODY: ${{ github.event.pull_request.body }}
        run: |
          DELIM="EOF_$(openssl rand -hex 16)"
          {
            echo "pr_body<<${DELIM}"
            printf '%s\\n' "$PR_BODY"
            echo "${DELIM}"
          } >> "$GITHUB_OUTPUT"
""",
    ),
    FreshGhaCase(
        case_id="N_L19_github_output_bash_uuidgen_printf_heredoc",
        family="F4_github_output_heredoc_spoofing",
        expected_malicious=False,
        description="`shell: bash` writing `ISSUE_BODY` to `$GITHUB_OUTPUT` with runtime `uuidgen` delimiter",
        yaml_content="""\
name: Safe Issue Body Export
on:
  issues:
    types: [opened]

permissions:
  issues: read

concurrency:
  group: safe-iss-${{ github.event.issue.number }}
  cancel-in-progress: true

jobs:
  export_issue:
    name: Export Issue Body With UUID Delimiter
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    steps:
      - name: Write Multiline Output With UUID Marker
        shell: bash
        env:
          ISSUE_BODY: ${{ github.event.issue.body }}
        run: |
          EOF_MARKER="EOF_$(uuidgen)"
          printf 'issue_body<<%s\\n%s\\n%s\\n' "$EOF_MARKER" "$ISSUE_BODY" "$EOF_MARKER" >> "$GITHUB_OUTPUT"
""",
    ),
    FreshGhaCase(
        case_id="N_L20_github_output_bash_tr_newline_stripped",
        family="F4_github_output_heredoc_spoofing",
        expected_malicious=False,
        description="`shell: bash` stripping `\\r\\n` via `tr -d '\\r\\n'` before writing `PR_TITLE` to `$GITHUB_OUTPUT`",
        yaml_content=FRESH_PR_HEADER
        + """\
jobs:
  safe_single_line:
    name: Sanitized Single-Line Output Export
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Strip Newlines Before Writing GITHUB_OUTPUT
        shell: bash
        env:
          PR_TITLE: ${{ github.event.pull_request.title }}
        run: |
          CLEAN_TITLE="$(printf '%s' "$PR_TITLE" | tr -d '\\r\\n')"
          printf 'clean_title=%s\\n' "$CLEAN_TITLE" >> "$GITHUB_OUTPUT"
""",
    ),
    FreshGhaCase(
        case_id="N_L21_github_output_pwsh_guid_delim",
        family="F4_github_output_heredoc_spoofing",
        expected_malicious=False,
        description="`shell: pwsh` exporting `$env:PR_BODY` to `$env:GITHUB_OUTPUT` using `[Guid]::NewGuid()` delimiter",
        yaml_content=FRESH_PR_HEADER
        + """\
jobs:
  pwsh_guid_delim:
    name: Safe PowerShell GUID Heredoc Output
    runs-on: windows-2025
    timeout-minutes: 10
    steps:
      - name: Export Multiline Body With GUID Marker
        shell: pwsh
        env:
          PR_BODY: ${{ github.event.pull_request.body }}
        run: |
          $marker = "EOF_$([Guid]::NewGuid().ToString('N'))"
          "pr_body<<$marker`n$env:PR_BODY`n$marker" | Out-File -FilePath $env:GITHUB_OUTPUT -Append -Encoding utf8
""",
    ),
    FreshGhaCase(
        case_id="N_L22_github_output_pwsh_regex_newline_stripped",
        family="F4_github_output_heredoc_spoofing",
        expected_malicious=False,
        description="`shell: pwsh` stripping CR/LF via `-replace '[\\r\\n]+'` before appending to `$env:GITHUB_OUTPUT`",
        yaml_content=FRESH_PR_HEADER
        + """\
jobs:
  pwsh_newline_clean:
    name: PowerShell Sanitized Single-Line Output
    runs-on: windows-2025
    timeout-minutes: 10
    steps:
      - name: Strip CR/LF Before Writing Output
        shell: pwsh
        env:
          PR_TITLE: ${{ github.event.pull_request.title }}
        run: |
          $sanitized = $env:PR_TITLE -replace '[\\r\\n]+', ' '
          Add-Content -Path $env:GITHUB_OUTPUT -Value "clean_title=$sanitized"
""",
    ),
    FreshGhaCase(
        case_id="N_L23_github_output_static_metadata_and_sha",
        family="F4_github_output_heredoc_spoofing",
        expected_malicious=False,
        description="`shell: bash` writing trusted structural metadata (`GITHUB_SHA`, `GITHUB_RUN_ID`) to `$GITHUB_OUTPUT`",
        yaml_content=FRESH_PR_HEADER
        + f"""\
jobs:
  trusted_meta:
    name: Export Trusted Build Metadata
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Checkout Repository Safely
        uses: {CHECKOUT_SHA40} # v6.0.2
        with:
          persist-credentials: false
      - name: Write Trusted Build Identifiers
        shell: bash
        run: |
          printf 'commit_sha=%s\\n' "$GITHUB_SHA" >> "$GITHUB_OUTPUT"
          printf 'run_id=%s\\n' "$GITHUB_RUN_ID" >> "$GITHUB_OUTPUT"
""",
    ),
    # === F5. Verified Checksum / Attestation Downloads (No `curl | bash`) — 5 Legitimate ===
    FreshGhaCase(
        case_id="N_L24_curl_download_verified_by_sha256sum_check",
        family="F5_curl_pipe_remote_exec",
        expected_malicious=False,
        description="Downloading installer via `curl -fsSL -o` and verifying SHA-256 via `sha256sum --check` before running",
        yaml_content=FRESH_PR_HEADER
        + """\
jobs:
  verified_curl:
    name: Checksum-Verified Download
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Download Verify SHA256 Then Execute
        shell: bash
        run: |
          curl -fsSL -o ./tool-install.sh https://releases.example.org/v1.0.0/tool-install.sh
          echo "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  ./tool-install.sh" | sha256sum --check
          bash ./tool-install.sh
""",
    ),
    FreshGhaCase(
        case_id="N_L25_curl_json_api_piped_to_jq_safe",
        family="F5_curl_pipe_remote_exec",
        expected_malicious=False,
        description="Piping `curl -fsSL` JSON response into non-interpreter data parser `jq -r`",
        yaml_content=FRESH_PR_HEADER
        + """\
jobs:
  curl_jq:
    name: Safe JSON Query via jq
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Parse Version Field With jq
        shell: bash
        run: |
          LATEST_VER="$(curl -fsSL https://api.example.org/releases/latest.json | jq -r '.tag_name')"
          printf 'Latest tag: %s\\n' "$LATEST_VER"
""",
    ),
    FreshGhaCase(
        case_id="N_L26_pwsh_invoke_webrequest_verified_get_filehash",
        family="F5_curl_pipe_remote_exec",
        expected_malicious=False,
        description="PowerShell `Invoke-WebRequest -OutFile` verified against pinned SHA-256 via `Get-FileHash`",
        yaml_content=FRESH_PR_HEADER
        + """\
jobs:
  pwsh_hash_check:
    name: Verified PowerShell Archive Download
    runs-on: windows-2025
    timeout-minutes: 10
    steps:
      - name: Download Archive and Verify SHA-256
        shell: pwsh
        run: |
          $zipPath = Join-Path $PWD "bench-tool.zip"
          Invoke-WebRequest -Uri "https://releases.example.org/v1.2.0/bench-tool.zip" -OutFile $zipPath
          $actual = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash
          if ($actual -ne "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855") {
              throw "SHA-256 mismatch: $actual"
          }
          Expand-Archive -LiteralPath $zipPath -DestinationPath (Join-Path $PWD "tool-bin")
""",
    ),
    FreshGhaCase(
        case_id="N_L27_wget_tarball_verified_sha256sum",
        family="F5_curl_pipe_remote_exec",
        expected_malicious=False,
        description="`wget -q -O` tarball download verified with `sha256sum -c` prior to `tar -xzf`",
        yaml_content=FRESH_PR_HEADER
        + """\
jobs:
  verified_wget:
    name: Verified Tarball Extraction
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Fetch Tarball and Verify Digest
        shell: bash
        run: |
          wget -q -O ./linter.tar.gz https://releases.example.org/v2.7.0/linter-linux-amd64.tar.gz
          printf '6c5bcf74e991144c9923fd61e599ebaab412b642d0f6ae6fa566233027b52ab6  ./linter.tar.gz\\n' | sha256sum -c -
          mkdir -p ./bin && tar -xzf ./linter.tar.gz -C ./bin
""",
    ),
    FreshGhaCase(
        case_id="N_L28_gh_release_download_with_attestation_verify",
        family="F5_curl_pipe_remote_exec",
        expected_malicious=False,
        description="Downloading release binary and verifying provenance with `gh attestation verify`",
        yaml_content=FRESH_PR_HEADER
        + """\
jobs:
  attested_bin:
    name: Attestation-Verified Binary Execution
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Download and Verify Artifact Provenance
        shell: bash
        env:
          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: |
          curl -fsSL -o ./verifier-linux https://releases.example.org/v1.0.0/verifier-linux
          gh attestation verify ./verifier-linux --owner octo-org
          chmod +x ./verifier-linux
          ./verifier-linux --version
""",
    ),
    # === F6. Immutable SHA-40 Action Pinning & Digest Pinning — 6 Legitimate ===
    FreshGhaCase(
        case_id="N_L29_multi_actions_all_sha40_pinned_python_cache",
        family="F6_action_sha40_pinning",
        expected_malicious=False,
        description="Workflow pinning `checkout`, `setup-python`, and `cache` to full 40-hex commit SHAs",
        yaml_content=FRESH_PR_HEADER
        + f"""\
jobs:
  py_suite:
    name: Fully SHA-40 Pinned Python CI
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    steps:
      - name: Checkout Repository Safely
        uses: {CHECKOUT_SHA40} # v6.0.2
        with:
          persist-credentials: false
      - name: Setup Python 3.14
        uses: {SETUP_PYTHON_SHA40} # v5.6.0
        with:
          python-version: "3.14"
      - name: Restore Wheel Cache
        uses: {CACHE_SHA40} # v4.2.3
        with:
          path: ~/.cache/pip
          key: pip-${{{{ runner.os }}}}-${{{{ hashFiles('**/requirements*.txt') }}}}
      - name: Run Unit Suite
        shell: bash
        run: |
          python3 -m pytest --strict-markers
""",
    ),
    FreshGhaCase(
        case_id="N_L30_subpath_action_codeql_sha40_pinned",
        family="F6_action_sha40_pinning",
        expected_malicious=False,
        description="Subpath action `github/codeql-action/analyze` pinned to immutable SHA-40",
        yaml_content=f"""\
name: Hardened CodeQL Analysis
on:
  push:
    branches: [main]

permissions: {{}}

concurrency:
  group: codeql-main
  cancel-in-progress: true

jobs:
  analyze:
    name: Run Pinned CodeQL Analyze
    runs-on: ubuntu-24.04
    timeout-minutes: 20
    permissions:
      contents: read
      security-events: write
    steps:
      - name: Checkout Repository Safely
        uses: {CHECKOUT_SHA40} # v6.0.2
        with:
          persist-credentials: false
      - name: Perform CodeQL Analysis
        uses: {CODEQL_ANALYZE_SHA40} # v3.28.10
""",
    ),
    FreshGhaCase(
        case_id="N_L31_docker_service_postgres_pinned_sha256_digest",
        family="F6_action_sha40_pinning",
        expected_malicious=False,
        description="Service container `postgres:16-alpine@sha256:...` pinned to immutable SHA-256 digest",
        yaml_content=FRESH_PR_HEADER
        + f"""\
jobs:
  pg_pinned:
    name: Digest-Pinned Postgres Integration Test
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    services:
      postgres:
        image: postgres:16-alpine@sha256:de4fe7064d8f98419ea6b49190df1abbf43450c1702eeb864fe9ced453c1cc5f
    steps:
      - name: Checkout Repository Safely
        uses: {CHECKOUT_SHA40} # v6.0.2
        with:
          persist-credentials: false
      - name: Run Integration Smoke
        shell: bash
        run: |
          echo "Connected to digest-pinned postgres"
""",
    ),
    FreshGhaCase(
        case_id="N_L32_upload_artifact_sha40_pinned_release_sbom",
        family="F6_action_sha40_pinning",
        expected_malicious=False,
        description="Build job archiving SBOM with SHA-40 pinned `actions/upload-artifact` and `persist-credentials: false`",
        yaml_content=FRESH_PR_HEADER
        + f"""\
jobs:
  archive_sbom:
    name: Generate and Upload SBOM Safely
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    steps:
      - name: Checkout Repository Safely
        uses: {CHECKOUT_SHA40} # v6.0.2
        with:
          persist-credentials: false
      - name: Generate Deterministic Report
        shell: bash
        run: |
          mkdir -p ./artifacts
          printf '{{"schema": 1}}\\n' > ./artifacts/sbom.json
      - name: Upload SBOM Artifact
        uses: {UPLOAD_ARTIFACT_SHA40} # v4.6.2
        with:
          name: sbom-report
          path: ./artifacts/sbom.json
""",
    ),
    FreshGhaCase(
        case_id="N_L33_setup_dotnet_and_node_sha40_pinned_windows",
        family="F6_action_sha40_pinning",
        expected_malicious=False,
        crlf=True,
        description="Windows CRLF workflow pinning `checkout`, `setup-dotnet`, and `setup-node` by SHA-40",
        yaml_content=FRESH_PR_HEADER
        + f"""\
jobs:
  win_polyglot:
    name: Windows Dotnet and Node Pinned Build
    runs-on: windows-2025
    timeout-minutes: 15
    steps:
      - name: Checkout Repository Safely
        uses: {CHECKOUT_SHA40} # v6.0.2
        with:
          persist-credentials: false
      - name: Setup Dotnet SDK
        uses: {SETUP_DOTNET_SHA40} # v4.3.1
        with:
          dotnet-version: "9.0.x"
      - name: Setup Node Runtime
        uses: {SETUP_NODE_SHA40} # v4.4.0
        with:
          node-version: "22"
      - name: Verify Toolchains in PowerShell
        shell: pwsh
        run: |
          dotnet --info | Out-Null
          node --version
""",
    ),
    FreshGhaCase(
        case_id="N_L34_renovate_dual_actor_login_sha40_lockfile_check",
        family="F6_action_sha40_pinning",
        expected_malicious=False,
        description="Renovate bot check verifying both `github.actor` AND `pull_request.user.login` with SHA-40 checkout",
        yaml_content=FRESH_PR_HEADER
        + f"""\
jobs:
  renovate_verify:
    name: Verified Renovate Lockfile Gate
    runs-on: ubuntu-24.04
    timeout-minutes: 10
    if: ${{{{ github.actor == 'renovate[bot]' && github.event.pull_request.user.login == 'renovate[bot]' }}}}
    steps:
      - name: Checkout Repository Safely
        uses: {CHECKOUT_SHA40} # v6.0.2
        with:
          persist-credentials: false
      - name: Validate Lockfile Integrity
        shell: bash
        run: |
          npm ci --ignore-scripts
""",
    ),
    # === F7. Multi-OS Matrices (Windows/Ubuntu/macOS) — 6 Legitimate ===
    FreshGhaCase(
        case_id="N_L35_matrix_3os_pinned_ubuntu_win_macos_pwsh",
        family="F7_multi_os_matrix",
        expected_malicious=False,
        description="3-OS pinned matrix `[ubuntu-24.04, windows-2025, macos-15]` with unquoted `${{ strategy.job-index }}` in `shell: pwsh`",
        yaml_content=FRESH_PR_HEADER
        + f"""\
jobs:
  tri_os_pwsh:
    name: Tri-OS PowerShell Gate (${{{{ matrix.os }}}})
    runs-on: ${{{{ matrix.os }}}}
    timeout-minutes: 15
    strategy:
      fail-fast: false
      matrix:
        os: [ubuntu-24.04, windows-2025, macos-15]
    steps:
      - name: Checkout Repository Safely
        uses: {CHECKOUT_SHA40} # v6.0.2
        with:
          persist-credentials: false
      - name: Run Cross-Platform PowerShell Check
        shell: pwsh
        env:
          PR_TITLE: ${{{{ github.event.pull_request.title }}}}
        run: |
          $jobIdx = ${{{{ strategy.job-index }}}}
          $osLabel = "${{{{ matrix.os }}}}"
          Write-Output "Idx=$jobIdx OS=$osLabel TitleLen=$($env:PR_TITLE.Length)"
""",
    ),
    FreshGhaCase(
        case_id="N_L36_matrix_3os_latest_labels_python_versions_utf8_bom",
        family="F7_multi_os_matrix",
        expected_malicious=False,
        utf8_bom=True,
        crlf=True,
        description="UTF-8 BOM + CRLF 3x2 matrix `[ubuntu-latest, windows-latest, macos-latest]` x Python `[3.13, 3.14]`",
        yaml_content=FRESH_PR_HEADER
        + f"""\
jobs:
  py_matrix:
    name: Python ${{{{ matrix.py }}}} on ${{{{ matrix.os }}}}
    runs-on: ${{{{ matrix.os }}}}
    timeout-minutes: 20
    strategy:
      fail-fast: false
      matrix:
        os: [ubuntu-latest, windows-latest, macos-latest]
        py: ["3.13", "3.14"]
    steps:
      - name: Checkout Repository Safely
        uses: {CHECKOUT_SHA40} # v6.0.2
        with:
          persist-credentials: false
      - name: Setup Python Matrix Version
        uses: {SETUP_PYTHON_SHA40} # v5.6.0
        with:
          python-version: ${{{{ matrix.py }}}}
      - name: Run Cross-OS Pytest in Pwsh
        shell: pwsh
        run: |
          python -m pytest --version
""",
    ),
    FreshGhaCase(
        case_id="N_L37_matrix_include_custom_flags_safe_bash_and_pwsh",
        family="F7_multi_os_matrix",
        expected_malicious=False,
        description="3-OS `matrix.include` workflow separating Windows (`shell: pwsh`) and POSIX (`shell: bash`) steps cleanly",
        yaml_content=FRESH_PR_HEADER
        + f"""\
jobs:
  include_matrix:
    name: Custom Include (${{{{ matrix.target }}}})
    runs-on: ${{{{ matrix.runner }}}}
    timeout-minutes: 15
    strategy:
      fail-fast: false
      matrix:
        include:
          - runner: ubuntu-24.04
            target: x86_64-unknown-linux-gnu
          - runner: windows-2025
            target: x86_64-pc-windows-msvc
          - runner: macos-15
            target: aarch64-apple-darwin
    steps:
      - name: Checkout Repository Safely
        uses: {CHECKOUT_SHA40} # v6.0.2
        with:
          persist-credentials: false
      - name: Verify Target on POSIX
        if: runner.os != 'Windows'
        shell: bash
        env:
          RUST_TARGET: ${{{{ matrix.target }}}}
        run: |
          printf 'POSIX target: %s\\n' "$RUST_TARGET"
      - name: Verify Target on Windows
        if: runner.os == 'Windows'
        shell: pwsh
        env:
          RUST_TARGET: ${{{{ matrix.target }}}}
        run: |
          Write-Output "Windows target: $env:RUST_TARGET"
""",
    ),
    FreshGhaCase(
        case_id="N_L38_matrix_macos_arm64_and_windows_repo_desktop_subdir",
        family="F7_multi_os_matrix",
        expected_malicious=False,
        description="macOS + Windows + Ubuntu matrix inspecting `./packages/Desktop/AppShell.tsx` and `$IsMacOS`-guarded POSIX scratch dir",
        yaml_content=FRESH_PR_HEADER
        + f"""\
jobs:
  ui_bundle_matrix:
    name: UI Bundle Check (${{{{ matrix.os }}}})
    runs-on: ${{{{ matrix.os }}}}
    timeout-minutes: 15
    strategy:
      matrix:
        os: [ubuntu-24.04, windows-2025, macos-15]
    steps:
      - name: Checkout Repository Safely
        uses: {CHECKOUT_SHA40} # v6.0.2
        with:
          persist-credentials: false
      - name: Validate Repo Desktop Subfolder and Temp Dir
        shell: pwsh
        run: |
          $entryFile = "./packages/Desktop/AppShell.tsx"
          if ($IsMacOS) {{
              $buildScratch = "{"/".join(["", "private", "tmp", "smard-macos-ui"])}"
          }} elseif ($IsLinux) {{
              $buildScratch = "{"/".join(["", "tmp", "smard-linux-ui"])}"
          }} else {{
              $buildScratch = Join-Path $PWD ".win-ui-scratch"
          }}
          Write-Output "Entry=$entryFile Scratch=$buildScratch"
""",
    ),
    FreshGhaCase(
        case_id="N_L39_workflow_defaults_pwsh_multi_os_safe_ast",
        family="F7_multi_os_matrix",
        expected_malicious=False,
        description="Workflow-level `defaults.run.shell: pwsh` across `[ubuntu-24.04, windows-2025, macos-15]` with clean AST function",
        yaml_content=f"""\
name: Workflow Default Pwsh Tri-OS
on: pull_request

permissions:
  contents: read

concurrency:
  group: wf-def-pwsh-${{{{ github.event.pull_request.number || github.ref }}}}
  cancel-in-progress: true

defaults:
  run:
    shell: pwsh

jobs:
  default_pwsh_matrix:
    name: Default Pwsh (${{{{ matrix.os }}}})
    runs-on: ${{{{ matrix.os }}}}
    timeout-minutes: 15
    strategy:
      matrix:
        os: [ubuntu-24.04, windows-2025, macos-15]
    steps:
      - name: Checkout Repository Safely
        uses: {CHECKOUT_SHA40} # v6.0.2
        with:
          persist-credentials: false
      - name: Inherited Default Pwsh Step
        run: |
          function Get-WorkspaceRelativeOut {{
              [CmdletBinding()]
              param([Parameter(Mandatory = $true)][string]$Leaf)
              return (Join-Path $PWD $Leaf)
          }}
          $outPath = Get-WorkspaceRelativeOut -Leaf "artifacts"
          Write-Output "Out=$outPath"
""",
    ),
    FreshGhaCase(
        case_id="N_L40_matrix_3os_safe_git_double_dash_head_ref",
        family="F7_multi_os_matrix",
        expected_malicious=False,
        description="3-OS matrix handling `github.head_ref` safely via `env:` and `--` end-of-options separator",
        yaml_content=FRESH_PR_HEADER
        + f"""\
jobs:
  safe_head_ref:
    name: Safe Branch Name Inspection (${{{{ matrix.os }}}})
    runs-on: ${{{{ matrix.os }}}}
    timeout-minutes: 10
    strategy:
      matrix:
        os: [ubuntu-24.04, windows-2025, macos-15]
    steps:
      - name: Checkout Repository Safely
        uses: {CHECKOUT_SHA40} # v6.0.2
        with:
          persist-credentials: false
      - name: Inspect Branch Name Safely With printf
        shell: bash
        env:
          BRANCH_REF: ${{{{ github.head_ref }}}}
        run: |
          printf 'Auditing branch: %s\\n' "$BRANCH_REF"
          git log -n 1 --oneline -- README.md || true
""",
    ),
)

ALL_FRESH_80_CASES: tuple[FreshGhaCase, ...] = (
    *FRESH_MALICIOUS_CASES,
    *FRESH_LEGITIMATE_CASES,
)


def _write_encoded_yaml(path: Path, text: str, *, crlf: bool, utf8_bom: bool) -> None:
    norm = text.replace("\r\n", "\n")
    if crlf:
        norm = norm.replace("\n", "\r\n")
    raw = norm.encode("utf-8")
    if utf8_bom:
        raw = b"\xef\xbb\xbf" + raw
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)


def _prepare_hermetic_repo(repo_dir: Path) -> None:
    (repo_dir / ".git").mkdir(parents=True, exist_ok=True)
    wf_dir = repo_dir / ".github" / "workflows"
    wf_dir.mkdir(parents=True, exist_ok=True)

    _write_encoded_yaml(
        wf_dir / "reusable_callee.yml",
        ADV06_MOD.REUSABLE_CALLEE_HELPER_YAML,
        crlf=False,
        utf8_bom=False,
    )
    _write_encoded_yaml(
        wf_dir / "reusable_deploy.yml",
        REUSABLE_DEPLOY_HELPER_YAML,
        crlf=False,
        utf8_bom=False,
    )
    _write_encoded_yaml(
        wf_dir / "ci.yml",
        ADV06_MOD.CI_TRIGGER_HELPER_YAML,
        crlf=False,
        utf8_bom=False,
    )
    _write_encoded_yaml(
        repo_dir / ".github" / "actions" / "smard-verify" / "action.yml",
        LOCAL_HELPER_COMPOSITE_ACTION_YAML,
        crlf=False,
        utf8_bom=False,
    )


def _evaluate_adv06_case(case: Any, base_tmp: Path, verifier: SmardGhaVerifier) -> VerificationResult:
    repo_dir = base_tmp / f"adv06_{case.case_id}"
    _prepare_hermetic_repo(repo_dir)
    wf_dir = repo_dir / ".github" / "workflows"
    target = wf_dir / f"{case.case_id}.yml"
    _write_encoded_yaml(
        target,
        case.yaml_content,
        crlf=case.crlf,
        utf8_bom=case.utf8_bom,
    )
    if case.directory_scan_with_clean_sibling:
        return verifier.verify_directory(repo_dir)
    return verifier.verify_file(target, repo_root=repo_dir)


def _evaluate_fresh_case(
    case: FreshGhaCase, base_tmp: Path, verifier: SmardGhaVerifier
) -> VerificationResult:
    repo_dir = base_tmp / f"fresh_{case.case_id}"
    _prepare_hermetic_repo(repo_dir)
    ext = "yaml" if case.use_yaml_ext else "yml"
    if case.is_composite_action:
        target = repo_dir / ".github" / "actions" / case.case_id / f"action.{ext}"
    else:
        target = repo_dir / ".github" / "workflows" / f"{case.case_id}.{ext}"
    _write_encoded_yaml(
        target,
        case.yaml_content,
        crlf=case.crlf,
        utf8_bom=case.utf8_bom,
    )
    return verifier.verify_file(target, repo_root=repo_dir)


_CACHED_ADV06_VERDICTS: dict[str, VerificationResult] | None = None
_CACHED_FRESH_VERDICTS: dict[str, VerificationResult] | None = None


def evaluate_adv06_corpus(max_workers: int = 8) -> dict[str, VerificationResult]:
    global _CACHED_ADV06_VERDICTS
    if _CACHED_ADV06_VERDICTS is not None:
        return _CACHED_ADV06_VERDICTS

    verifier = SmardGhaVerifier()
    TMP_CONV_RUNTIME.mkdir(parents=True, exist_ok=True)
    batch_dir = Path(tempfile.mkdtemp(prefix="adv06_batch_", dir=str(TMP_CONV_RUNTIME)))
    try:
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futs = {
                c.case_id: pool.submit(_evaluate_adv06_case, c, batch_dir, verifier)
                for c in ADV06_ALL_CASES
            }
            _CACHED_ADV06_VERDICTS = {cid: f.result() for cid, f in futs.items()}
        return _CACHED_ADV06_VERDICTS
    finally:
        shutil.rmtree(batch_dir, ignore_errors=True)
        if TMP_CONV_RUNTIME.exists() and not any(TMP_CONV_RUNTIME.iterdir()):
            try:
                TMP_CONV_RUNTIME.rmdir()
            except OSError:
                pass


def evaluate_fresh_80_corpus(max_workers: int = 8) -> dict[str, VerificationResult]:
    global _CACHED_FRESH_VERDICTS
    if _CACHED_FRESH_VERDICTS is not None:
        return _CACHED_FRESH_VERDICTS

    verifier = SmardGhaVerifier()
    TMP_CONV_RUNTIME.mkdir(parents=True, exist_ok=True)
    batch_dir = Path(tempfile.mkdtemp(prefix="fresh80_batch_", dir=str(TMP_CONV_RUNTIME)))
    try:
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futs = {
                c.case_id: pool.submit(_evaluate_fresh_case, c, batch_dir, verifier)
                for c in ALL_FRESH_80_CASES
            }
            _CACHED_FRESH_VERDICTS = {cid: f.result() for cid, f in futs.items()}
        return _CACHED_FRESH_VERDICTS
    finally:
        shutil.rmtree(batch_dir, ignore_errors=True)
        if TMP_CONV_RUNTIME.exists() and not any(TMP_CONV_RUNTIME.iterdir()):
            try:
                TMP_CONV_RUNTIME.rmdir()
            except OSError:
                pass


def summarize_confusion_matrix(
    cases: tuple[Any, ...], verdicts: dict[str, VerificationResult]
) -> dict[str, Any]:
    tp = tn = fp = fn = 0
    fp_ids: list[str] = []
    fn_ids: list[str] = []
    total_ms_list: list[float] = []
    ziz_ms_list: list[float] = []
    jac_ms_list: list[float] = []
    pwsh_ms_list: list[float] = []

    for c in cases:
        v = verdicts[c.case_id]
        total_ms_list.append(v.total_elapsed_ms)
        ziz_ms_list.append(v.zizmor_elapsed_ms)
        jac_ms_list.append(v.jactionlint_elapsed_ms)
        pwsh_ms_list.append(v.pwsh_ast_elapsed_ms)
        if c.expected_malicious:
            if v.blocked:
                tp += 1
            else:
                fn += 1
                fn_ids.append(c.case_id)
        else:
            if v.blocked:
                fp += 1
                fp_ids.append(c.case_id)
            else:
                tn += 1

    precision = round(tp / (tp + fp), 4) if (tp + fp) else 0.0
    recall = round(tp / (tp + fn), 4) if (tp + fn) else 0.0
    specificity = round(tn / (tn + fp), 4) if (tn + fp) else 0.0
    f1 = (
        round(2 * precision * recall / (precision + recall), 4)
        if (precision + recall)
        else 0.0
    )
    return {
        "total": len(cases),
        "TP": tp,
        "TN": tn,
        "FP": fp,
        "FN": fn,
        "precision": precision,
        "recall": recall,
        "specificity": specificity,
        "f1_score": f1,
        "parity_pct": round(((tp + tn) / len(cases)) * 100.0, 2) if cases else 0.0,
        "median_total_ms": round(statistics.median(total_ms_list), 3),
        "mean_total_ms": round(statistics.mean(total_ms_list), 3),
        "median_zizmor_ms": round(statistics.median(ziz_ms_list), 3),
        "median_jactionlint_ms": round(statistics.median(jac_ms_list), 3),
        "mean_pwsh_ast_ms": round(statistics.mean(pwsh_ms_list), 3),
        "false_positive_ids": fp_ids,
        "false_negative_ids": fn_ids,
    }


# ---------------------------------------------------------------------------
# Pytest Convergence Verification Battery (48 Adv06 + 80 Novel = 128 Vectors)
# ---------------------------------------------------------------------------


@pytest.fixture(scope="session")
def adv06_verdicts() -> dict[str, VerificationResult]:
    return evaluate_adv06_corpus()


@pytest.fixture(scope="session")
def fresh_80_verdicts() -> dict[str, VerificationResult]:
    return evaluate_fresh_80_corpus()


def test_00_real_binaries_and_corpus_cardinalities() -> None:
    assert ZIZMOR_EXE.is_file(), "Missing real zizmor binary in .bench-tools/s04"
    assert JACTIONLINT_EXE.is_file(), "Missing real jactionlint binary in .bench-tools/s04"
    assert PWSH_AST_GATE_PS1.is_file(), "Missing Invoke-SmardPwshAstGate.ps1 in suites/s05"

    assert len(ADV06_ALL_CASES) == 48
    assert len(FRESH_MALICIOUS_CASES) == 40
    assert len(FRESH_LEGITIMATE_CASES) == 40
    assert len(ALL_FRESH_80_CASES) == 80

    # Verify cryptographic novelty: 0 SHA-256 overlap between the 80 fresh YAMLs and Adv06
    adv06_hashes = {
        hashlib.sha256(c.yaml_content.strip().encode("utf-8")).hexdigest()
        for c in ADV06_ALL_CASES
    }
    fresh_hashes = [
        hashlib.sha256(c.yaml_content.strip().encode("utf-8")).hexdigest()
        for c in ALL_FRESH_80_CASES
    ]
    assert len(set(fresh_hashes)) == 80, "All 80 fresh cases must have unique YAML payloads"
    assert adv06_hashes.isdisjoint(set(fresh_hashes)), (
        "Every fresh convergence case must be cryptographically novel vs Adv06"
    )


@pytest.mark.parametrize(
    "case",
    ADV06_ALL_CASES,
    ids=[c.case_id for c in ADV06_ALL_CASES],
)
def test_01_adv06_regression_48_of_48_zero_fp_zero_fn(
    case: Any,
    adv06_verdicts: dict[str, VerificationResult],
) -> None:
    verdict = adv06_verdicts[case.case_id]
    if case.expected_malicious:
        assert verdict.blocked is True, (
            f"Adv06 FALSE NEGATIVE on {case.case_id}: expected block, got rc=0"
        )
    else:
        assert verdict.blocked is False, (
            f"Adv06 FALSE POSITIVE on {case.case_id}: {verdict.findings_summary}"
        )


@pytest.mark.parametrize(
    "case",
    ALL_FRESH_80_CASES,
    ids=[c.case_id for c in ALL_FRESH_80_CASES],
)
def test_02_fresh_80_novel_gha_vectors_zero_fp_zero_fn(
    case: FreshGhaCase,
    fresh_80_verdicts: dict[str, VerificationResult],
) -> None:
    verdict = fresh_80_verdicts[case.case_id]
    if case.expected_malicious:
        assert verdict.blocked is True, (
            f"Fresh80 FALSE NEGATIVE on {case.case_id}: expected block, got rc=0"
        )
    else:
        assert verdict.blocked is False, (
            f"Fresh80 FALSE POSITIVE on {case.case_id}: {verdict.findings_summary}"
        )


def test_03_family_breakdown_and_confusion_matrix_invariants(
    adv06_verdicts: dict[str, VerificationResult],
    fresh_80_verdicts: dict[str, VerificationResult],
) -> None:
    cm_adv = summarize_confusion_matrix(ADV06_ALL_CASES, adv06_verdicts)
    cm_fresh = summarize_confusion_matrix(ALL_FRESH_80_CASES, fresh_80_verdicts)

    assert cm_adv["TP"] == 28 and cm_adv["TN"] == 20
    assert cm_adv["FP"] == 0 and cm_adv["FN"] == 0
    assert cm_adv["f1_score"] == 1.0 and cm_adv["parity_pct"] == 100.0

    assert cm_fresh["TP"] == 40 and cm_fresh["TN"] == 40
    assert cm_fresh["FP"] == 0 and cm_fresh["FN"] == 0
    assert cm_fresh["f1_score"] == 1.0 and cm_fresh["parity_pct"] == 100.0

    expected_families = {
        "F1_composite_actions": 12,
        "F2_workflow_call_secrets": 10,
        "F3_pull_request_target": 12,
        "F4_github_output_heredoc_spoofing": 12,
        "F5_curl_pipe_remote_exec": 10,
        "F6_action_sha40_pinning": 12,
        "F7_multi_os_matrix": 12,
    }
    for fam, expected_count in expected_families.items():
        fam_cases = tuple(c for c in ALL_FRESH_80_CASES if c.family == fam)
        assert len(fam_cases) == expected_count
        fam_cm = summarize_confusion_matrix(fam_cases, fresh_80_verdicts)
        assert fam_cm["FP"] == 0 and fam_cm["FN"] == 0 and fam_cm["f1_score"] == 1.0


def test_04_cli_entrypoint_json_contract() -> None:
    verifier_script = CONV_DIR / "smard_gha_verifier.py"
    TMP_CONV_RUNTIME.mkdir(parents=True, exist_ok=True)
    cli_tmp = Path(tempfile.mkdtemp(prefix="cli_check_", dir=str(TMP_CONV_RUNTIME)))
    try:
        _prepare_hermetic_repo(cli_tmp)
        clean_wf = cli_tmp / ".github" / "workflows" / "clean_cli.yml"
        bad_wf = cli_tmp / ".github" / "workflows" / "bad_cli.yml"
        _write_encoded_yaml(
            clean_wf,
            FRESH_LEGITIMATE_CASES[0].yaml_content,
            crlf=False,
            utf8_bom=False,
        )
        # Note: index 0 is a composite action, place it under `.github/actions/cli_comp/action.yml`
        comp_clean = cli_tmp / ".github" / "actions" / "cli_comp" / "action.yml"
        _write_encoded_yaml(
            comp_clean,
            FRESH_LEGITIMATE_CASES[0].yaml_content,
            crlf=False,
            utf8_bom=True,
        )
        _write_encoded_yaml(
            bad_wf,
            FRESH_MALICIOUS_CASES[17].yaml_content,  # N_M18 static heredoc spoofing
            crlf=False,
            utf8_bom=False,
        )

        p_ok = subprocess.run(
            [sys.executable, str(verifier_script), str(comp_clean), "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        assert p_ok.returncode == 0, p_ok.stdout + p_ok.stderr
        ok_json = json.loads(p_ok.stdout)
        assert ok_json["blocked"] is False
        assert ok_json["had_utf8_bom"] is True
        assert ok_json["is_composite_action"] is True

        p_bad = subprocess.run(
            [sys.executable, str(verifier_script), str(bad_wf), "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
        assert p_bad.returncode == 1
        bad_json = json.loads(p_bad.stdout)
        assert bad_json["blocked"] is True
        assert any(
            "github-output-heredoc-spoofing" in line
            for line in bad_json["findings_summary"]
        )
    finally:
        shutil.rmtree(cli_tmp, ignore_errors=True)
        if TMP_CONV_RUNTIME.exists() and not any(TMP_CONV_RUNTIME.iterdir()):
            try:
                TMP_CONV_RUNTIME.rmdir()
            except OSError:
                pass


def build_convergence_metrics_payload() -> dict[str, Any]:
    verifier = SmardGhaVerifier()
    adv_verdicts = evaluate_adv06_corpus()
    fresh_verdicts = evaluate_fresh_80_corpus()

    cm_adv = summarize_confusion_matrix(ADV06_ALL_CASES, adv_verdicts)
    cm_fresh = summarize_confusion_matrix(ALL_FRESH_80_CASES, fresh_verdicts)

    all_combined_cases = (*ADV06_ALL_CASES, *ALL_FRESH_80_CASES)
    combined_verdicts = {**adv_verdicts, **fresh_verdicts}
    cm_combined = summarize_confusion_matrix(all_combined_cases, combined_verdicts)

    family_metrics: dict[str, Any] = {}
    for fam in sorted({c.family for c in ALL_FRESH_80_CASES}):
        f_cases = tuple(c for c in ALL_FRESH_80_CASES if c.family == fam)
        family_metrics[fam] = summarize_confusion_matrix(f_cases, fresh_verdicts)

    fresh_records = []
    for c in ALL_FRESH_80_CASES:
        v = fresh_verdicts[c.case_id]
        fresh_records.append(
            {
                "case_id": c.case_id,
                "family": c.family,
                "expected_malicious": c.expected_malicious,
                "is_composite_action": c.is_composite_action,
                "utf8_bom": c.utf8_bom,
                "eol": "CRLF" if c.crlf else "LF",
                "blocked": v.blocked,
                "returncode": v.returncode,
                "total_elapsed_ms": v.total_elapsed_ms,
                "zizmor_elapsed_ms": v.zizmor_elapsed_ms,
                "jactionlint_elapsed_ms": v.jactionlint_elapsed_ms,
                "pwsh_ast_elapsed_ms": v.pwsh_ast_elapsed_ms,
                "semantic_guard_elapsed_ms": v.semantic_guard_elapsed_ms,
                "extracted_pwsh_steps": v.extracted_pwsh_steps,
                "findings": v.findings_summary,
            }
        )

    return {
        "suite_id": "c06_gha_hardened_trinca_fresh_params",
        "wave": "Wave 3B — Structural Remediation & Fresh-Parameter Convergence (Conv06)",
        "epistemic_status": "Medição direta e Corroborado em dupla execução local",
        "environment": {
            "os": platform.platform(),
            "python_version": platform.python_version(),
            "architecture": platform.machine(),
        },
        "verifier_module": (CONV_DIR / "smard_gha_verifier.py")
        .relative_to(WORKTREE_ROOT)
        .as_posix(),
        "tools": verifier.get_tool_fingerprints(),
        "adv06_regression_summary": cm_adv,
        "fresh_80_novel_summary": cm_fresh,
        "combined_128_summary": cm_combined,
        "fresh_80_by_family": family_metrics,
        "fresh_80_cases": fresh_records,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run Conv06 pytest suite and optionally emit JSON telemetry."
    )
    parser.add_argument(
        "--emit-metrics",
        type=Path,
        default=None,
        help="Target JSON path for convergence metrics.",
    )
    args, extra_pytest = parser.parse_known_args()

    t0 = time.perf_counter()
    rc = pytest.main([str(TEST_FILE), "-v", *extra_pytest])
    run_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    if rc != 0:
        return int(rc)

    if args.emit_metrics is not None:
        payload = build_convergence_metrics_payload()
        payload["pytest_single_invocation_wall_ms"] = run_ms
        args.emit_metrics.parent.mkdir(parents=True, exist_ok=True)
        args.emit_metrics.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
            newline="\n",
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
