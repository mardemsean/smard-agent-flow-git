Version: 0.9.0
Website: https://github.com/mardemsean/smard-agent-flow-git
Changelog: Initial v0.9.0 how-to guide.
Copyright: 2026 Sean Mardem and SMard Labs®️

# How-To 10: Windows and Git Troubleshooting and Four-Harness Smoke Tests

Most v0.9.0 installation and promotion failures on Windows come from invisible byte differences (CRLF, UTF-8 BOM, stray
`.pyc` caches) or from running a human-only action inside an agent process. This guide gives deterministic fixes and a
five-step smoke procedure across Antigravity, Codex, Kimi Code, and Muse Code.

## Goal

Eliminate line-ending, encoding, isolation, and cache drift; recover safely from failed 3A promotions and hash mismatch;
and prove that all four supported harnesses load the exact same skill and method bundle.

## Prerequisites

- Python 3.12+ on `PATH` (`python --version`), Git for Windows, and PowerShell 7 (`pwsh`).
- An isolated Git worktree under your worktrees directory, never the canonical main checkout. Do not run `git commit`,
  `git push`, or merge while diagnosing.
- Familiarity with scripts/check_guardrails.py,
  plugin/install_harnesses.py, and [RULES.md](../../../../RULES.md) R7 and R8.

## Step-by-Step Procedure

### Step 1: Normalize LF Line Endings on Windows

CRLF breaks POSIX shell hooks, changes SHA-256 digests against Git blobs, and trips strict parsers. Inspect first:

```powershell
git config --show-origin core.autocrlf
git ls-files --eol docs/production-workflow/spec-ontology
```

Set `git config core.autocrlf input` (or rely on the v0.9.0 `.gitattributes` rule `* text=auto eol=lf` from PR v090-01,
written as a literal because that file belongs to another PR). Normalize existing tracked text files with
`git add --renormalize .` and inspect `git diff --cached --stat` before staging anything else. Never use `--no-verify` or
skip hooks to push a line-ending failure through.

### Step 2: Run Python Isolated with `python -I -B` and Zero `__pycache__`

Always prefix Python entrypoints with `-I -B`:

- `-I` (isolated mode) removes the current working directory and `PYTHONPATH` from `sys.path` and ignores user
  site-packages, blocking shadow modules such as a local `json.py` and environment injection.
- `-B` prevents writing `.pyc` bytecode files and `__pycache__` directories. Pass `-B` explicitly to child Python processes
  as well, as tests/test_v090_antepilot_guards.py does, because flags do
  not automatically propagate to every spawned interpreter.

`.gitignore` ignores `__pycache__/` and `*.pyc`, so they are invisible to plain `git status`. Detect leftovers with
`git status --short --ignored` and remove only untracked `__pycache__` directories and `.pyc` files after listing them:

```powershell
Get-ChildItem -Recurse -Force -Directory -Filter __pycache__ | Where-Object { $_.FullName -notmatch '\\.git\\' }
```

Confirm that list contains only bytecode caches before deleting; never delete a tracked file or any folder you cannot
identify as generated cache.

### Step 3: Enforce UTF-8 Without BOM and Clean Console Output

Windows PowerShell 5.1 `Set-Content -Encoding utf8` and `Out-File -Encoding utf8` prepend a UTF-8 BOM (`EF BB BF`), breaking strict JSON readers and scripts/check_guardrails.py checks. Write via Python `write_bytes(text.encode("utf-8"))` or .NET `[Text.UTF8Encoding]::new($false)`, never `Out-File`.
On cp1252 consoles, `print()` of non-ASCII text under `python -I` can raise `UnicodeEncodeError`; emit bytes to `sys.stdout.buffer` and decode with explicit `encoding="utf-8"`.

### Step 4: Recover from Failed Promotion or Hash Drift

Never edit a receipt JSON by hand to silence a mismatch. Match the symptom to its safe recovery:

| Symptom | Root cause | Safe recovery (human performed) |
| :--- | :--- | :--- |
| `specs-promote` exits at once | Agent subprocess, pipe without TTY, or agent env vars detected | Open a real human terminal outside the agent and run it there |
| Password dialog rejected | Wrong password or missing `%USERPROFILE%\.smaf\promoter_verifier.json` | Re-enter password, or provision verifier locally outside Git |
| Receipt hash mismatch | Promoted file edited after 3A promotion (hash drift) | Run `git diff` on the contract; restore exact promoted bytes if unauthorized, or draft a `-DRAFT` amendment and re-run `specs-promote` |
| Nonce reuse or broken chain | Receipt copied or amended without linking prior receipt | Delete nothing; run `specs-doctor` and re-promote so a fresh single-use nonce and `previous_receipt` link are minted |
| PreToolUse block on copy | Agent attempted to move draft out of `specs/drafts/` | Stop agent workaround attempts and hand the command to the human |

Every re-promotion computes fresh SHA-256 digests and links `previous_receipt`; `specs-doctor`, pre-commit hooks, and GitHub Actions verify the chain without the password verifier file.

### Step 5: Run the Five-Step Smoke Verification Across All Four Harnesses

The installer targets the four v0.9.0 harnesses by tokens `antigravity,codex,kimi,muse` (or `all`), with default roots
`~/.gemini/config/plugins/smard-agent-flow`, `$CODEX_HOME` or `~/.codex`, `~/.kimi-code`, and `~/.config/muse` defined in
`plugin/harnesses/fs_safety.py`. Run the smoke in order:

1. **Repository and bundle parity:** run `python -I -B scripts/check_guardrails.py --mode pre-commit --json`,
   `python -I -B tests/test_v090_antepilot_guards.py`, `pwsh -NoProfile -File plugin/test.ps1`, and
   `pwsh -NoProfile -File plugin/sync-method.ps1 -Check`. After editing canonical method docs, run `sync-method.ps1`
   without `-Check` in its own commit so the mirror is refreshed deliberately, never during an unrelated PR.
2. **Non-mutating install plan:** run `python -I -B plugin/install_harnesses.py --dry-run --harnesses all --json`. Confirm
   exit code `0` and `"ok": true` in the JSON plan.
3. **Sandboxed install across all four targets:** create four empty temporary directories and pass them via
   `--antigravity-root`, `--codex-home`, `--kimi-home`, and `--muse-config-dir` with
   `--claude-config-dir` also pointed at a temp folder if needed. This exercises real installation without touching user
   profiles; operator profile installs run only with explicit human authorization (R8).
4. **Hash and digest verification (`--verify-only`):** re-run the same command with `--verify-only` and `--json`
   (plus the four sandbox root flags when sandboxed). Confirm top-level `"ok": true` and `ok: true` on `verify.antigravity`,
   `verify.codex`, `verify.kimi`, and `verify.muse`, with `skills_verified == skills_expected` and `templates_v2_verified ==
   templates_v2_expected` for each.
5. **Live harness session smoke:** start a fresh CLI or IDE session in each of Antigravity, Codex, Kimi Code, and Muse
   Code pointed at a disposable test repository. Invoke the `start-flow` router skill (or the v0.9.0 `:method` alias)
   and confirm the router resolves the method root, reads workspace state read-only, and lists `specs-help` when the
   v0.9.0 command engine is installed. Record a 4-of-4 pass note outside tracked Git files.

## Complete Valid Example

The PowerShell 7 block below verifies line endings, BOM absence, zero bytecode caches, and runs a fully sandboxed
four-harness smoke install plus `--verify-only` check without touching any real user harness directory:

```powershell
$ErrorActionPreference = 'Stop'
$files = Get-ChildItem docs/production-workflow/spec-ontology/how-to -Filter *.md
foreach ($f in $files) {
  $b = [IO.File]::ReadAllBytes($f.FullName)
  if ($b.Length -ge 3 -and $b[0] -eq 0xEF -and $b[1] -eq 0xBB -and $b[2] -eq 0xBF) { throw "BOM: $($f.Name)" }
  if ([Text.Encoding]::UTF8.GetString($b) -match "`r`n") { throw "CRLF: $($f.Name)" }
}
$s = Join-Path $env:TEMP ("smaf-smoke-" + [guid]::NewGuid().ToString('N'))
$roots = @('agy','codex','kimi','muse') | ForEach-Object { Join-Path $s $_ }
$pyArgs = @('-I','-B','plugin/install_harnesses.py','--harnesses','all','--json',
  '--antigravity-root',$roots[0],'--codex-home',$roots[1],'--kimi-home',$roots[2],'--muse-config-dir',$roots[3])
$inst = & python @pyArgs | ConvertFrom-Json
$ver  = & python @pyArgs '--verify-only' | ConvertFrom-Json
if (-not $inst.ok -or -not $ver.ok) { throw "Smoke failed: inspect JSON report" }
Remove-Item -LiteralPath $s -Recurse -Force
Write-Output "SMOKE 4/4 OK (sandbox removed)"
```

## Expected Verification Result

- BOM and CRLF loop finishes silently with zero throws, and `git ls-files --eol` shows `i/lf w/lf` on text files.
- Zero `__pycache__` folders exist outside `.git` after test and smoke runs.
- `--verify-only --json` returns `ok: true` and verified counts matching expected counts for all four targets.
- Each live harness session opens the router skill on the disposable repo and reports matching method state.

## How to Roll Back

The sandbox smoke deletes only its own `$env:TEMP` folder tree and touches no user profile. If you ran an authorized
profile-level install that failed verification, re-run `install_harnesses.py` from the last known-good commit (the
installer backs up differing files and never removes files it does not own). For repository file normalizations that
introduced unwanted diffs, revert via a new `git revert` commit rather than rewriting history or force-pushing. Never
roll back a failed 3A promotion by deleting receipts or editing hashes manually; follow Step 4 re-promotion instead.
