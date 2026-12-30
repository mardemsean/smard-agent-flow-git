#Requires -Version 7.2
<#
.SYNOPSIS
Idempotent, fail-closed bootstrapper deploying SMard-Agent-Flow v0.7.0 governance, 25 chained templates,
conformance tick-form & blank append-only bug-triage ledger, spec_governor SQLite FTS5 reference injector,
optional provider-agnostic local reviewer (`dual_reviewer.py`, configured via operator-local environment variables), and immutable per-worktree Git/PR gates.
.PARAMETER TargetRepo
Target repository path. Defaults to current PowerShell FileSystem provider location.
.PARAMETER ProjectSlug
Optional project slug used in starter constitution pointer if absent.
.PARAMETER InitGitHook
Provision immutable hook runtime/wrappers inside `<worktree-git-dir>/smard-hooks/{bin,runtime,legacy}` and bind
`core.hooksPath` to `<worktree-git-dir>/smard-hooks/bin` (using `--worktree` when linked worktrees or
`extensions.worktreeConfig` are active so sibling worktrees remain isolated).
.PARAMETER HooksOnly
Provision ONLY the immutable `<worktree-git-dir>/smard-hooks/{bin,runtime,legacy}` vault and `core.hooksPath`
binding without writing product starter templates or starter Markdown files into the working tree.
.PARAMETER ForceOverwriteTemplates
Explicitly overwrite customized files strictly inside `TEMPLATES\v0.7.0`.
.PARAMETER ForceOverwriteRuntime
Explicitly overwrite differing tracked runtime scripts (`scripts\*`, `spec_governor\*`, `.github\workflows\pr-deterministic-gate.yml`,
`tests\verify_templates_v2.py`, or customized `.githooks\*`).
#>
param(
    [string]$TargetRepo = (Get-Location -PSProvider FileSystem).ProviderPath,
    [string]$ProjectSlug = "",
    [switch]$InitGitHook = $true,
    [switch]$HooksOnly = $false,
    [switch]$ForceOverwriteTemplates = $false,
    [switch]$ForceOverwriteRuntime = $false
)

$ErrorActionPreference = "Stop"
$IsWinPlatform = ($IsWindows -or $env:OS -eq "Windows_NT")
$IsMacPlatform = [System.Runtime.InteropServices.RuntimeInformation]::IsOSPlatform([System.Runtime.InteropServices.OSPlatform]::OSX)
$PsBaseDir = (Get-Location -PSProvider FileSystem).ProviderPath

function Test-IsDarwinSystemRootAlias {
    param([string]$LiteralPath)
    if (-not $IsMacPlatform) {
        return $false
    }
    $parent = [System.IO.Path]::GetDirectoryName($LiteralPath)
    $leaf = [System.IO.Path]::GetFileName($LiteralPath)
    if (($parent -ne "/") -or ($leaf -notin @("var", "tmp", "etc"))) {
        return $false
    }
    if (-not (Test-Path -LiteralPath $LiteralPath)) {
        return $false
    }
    $item = Get-Item -LiteralPath $LiteralPath -Force
    $lt = [string]$item.LinkTarget
    return ($lt -in @("private/$leaf", "/private/$leaf"))
}

function Resolve-PsFullPath {
    param([string]$InputPath, [string]$BaseDir = $PsBaseDir)
    if ($InputPath -eq "~") {
        $full = [System.IO.Path]::GetFullPath([Environment]::GetFolderPath("UserProfile"))
    } elseif ($InputPath.StartsWith("~/") -or $InputPath.StartsWith("~\")) {
        $homeDir = [Environment]::GetFolderPath("UserProfile")
        $full = [System.IO.Path]::GetFullPath((Join-Path $homeDir $InputPath.Substring(2)))
    } elseif ([System.IO.Path]::IsPathRooted($InputPath)) {
        $full = [System.IO.Path]::GetFullPath($InputPath)
    } else {
        $full = [System.IO.Path]::GetFullPath((Join-Path $BaseDir $InputPath))
    }
    if ($IsMacPlatform) {
        foreach ($aliasName in @("tmp", "var", "etc")) {
            $aliasRoot = "/$aliasName"
            if (($full -eq $aliasRoot -or $full.StartsWith("$aliasRoot/")) -and (Test-IsDarwinSystemRootAlias -LiteralPath $aliasRoot)) {
                $full = "/private" + $full
                break
            }
        }
    }
    return $full
}

$FlowRoot = (Resolve-PsFullPath -InputPath (Split-Path -Parent $PSScriptRoot)).TrimEnd('\', '/')
$TargetRepoFull = (Resolve-PsFullPath -InputPath $TargetRepo).TrimEnd('\', '/')
if ([string]::IsNullOrWhiteSpace($ProjectSlug)) {
    $ProjectSlug = Split-Path -Leaf $TargetRepoFull
}
$TplSrc = Join-Path $FlowRoot "docs\production-workflow\templates-v2"

$AllGitHookStages = @(
    "applypatch-msg", "pre-applypatch", "post-applypatch",
    "pre-commit", "pre-merge-commit", "prepare-commit-msg", "commit-msg", "post-commit",
    "pre-rebase", "post-checkout", "post-merge", "pre-push",
    "pre-receive", "update", "proc-receive", "post-receive", "post-update",
    "reference-transaction", "push-to-checkout", "pre-auto-gc", "post-rewrite",
    "sendemail-validate", "fsmonitor-watchman",
    "p4-changelist", "p4-prepare-changelist", "p4-post-changelist", "p4-pre-submit",
    "post-index-change"
)

function Test-IsReparsePoint {
    param([string]$LiteralPath)
    if (-not (Test-Path -LiteralPath $LiteralPath)) {
        return $false
    }
    $item = Get-Item -LiteralPath $LiteralPath -Force
    return (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
}

function Assert-NoReparseAncestors {
    param([string]$CandidatePath)
    $rawCheck = if ($CandidatePath -eq "~") {
        [Environment]::GetFolderPath("UserProfile")
    } elseif ($CandidatePath.StartsWith("~/") -or $CandidatePath.StartsWith("~\")) {
        Join-Path ([Environment]::GetFolderPath("UserProfile")) $CandidatePath.Substring(2)
    } elseif ([System.IO.Path]::IsPathRooted($CandidatePath)) {
        $CandidatePath
    } else {
        Join-Path $PsBaseDir $CandidatePath
    }
    $rootAnchor = [System.IO.Path]::GetPathRoot($rawCheck)
    if ($rootAnchor) {
        $restRel = $rawCheck.Substring($rootAnchor.Length)
        $walkCur = $rootAnchor
        foreach ($seg in ($restRel -split '[\\/]+')) {
            if ([string]::IsNullOrEmpty($seg) -or $seg -eq ".") { continue }
            if ($seg -eq "..") {
                if ((Test-Path -LiteralPath $walkCur) -and (Test-IsReparsePoint -LiteralPath $walkCur)) {
                    throw "SECURITY BLOCKED: symlink or junction traversed before '..' at '$walkCur'."
                }
                $parentWalk = [System.IO.Path]::GetDirectoryName($walkCur.TrimEnd('\', '/'))
                $walkCur = if ($parentWalk) { $parentWalk } else { $rootAnchor }
                continue
            }
            $nextWalk = Join-Path $walkCur $seg
            if (Test-IsDarwinSystemRootAlias -LiteralPath $nextWalk) {
                $walkCur = "/private/$seg"
                continue
            }
            $walkCur = $nextWalk
            if ((Test-Path -LiteralPath $walkCur) -and (Test-IsReparsePoint -LiteralPath $walkCur)) {
                throw "SECURITY BLOCKED: symlink or junction component '$walkCur' rejected."
            }
        }
    }
    $full = Resolve-PsFullPath -InputPath $CandidatePath
    $cur = $full
    while (-not [string]::IsNullOrEmpty($cur)) {
        $parent = [System.IO.Path]::GetDirectoryName($cur)
        if ([string]::IsNullOrEmpty($parent) -or $parent -eq $cur) {
            break
        }
        if (Test-IsDarwinSystemRootAlias -LiteralPath $cur) {
            $cur = $parent
            continue
        }
        if ((Test-Path -LiteralPath $cur) -and (Test-IsReparsePoint -LiteralPath $cur)) {
            throw "SECURITY BLOCKED: symlink or junction component '$cur' rejected."
        }
        $cur = $parent
    }
}

function Test-IsContainedUnder {
    param([string]$RootPath, [string]$CandidatePath)
    if ([string]::IsNullOrWhiteSpace($RootPath) -or [string]::IsNullOrWhiteSpace($CandidatePath)) {
        return $false
    }
    $rootNorm = (Resolve-PsFullPath -InputPath $RootPath).TrimEnd('\', '/')
    $candFull = (Resolve-PsFullPath -InputPath $CandidatePath -BaseDir $rootNorm).TrimEnd('\', '/')
    $cmp = if ($IsWinPlatform) { [System.StringComparison]::OrdinalIgnoreCase } else { [System.StringComparison]::Ordinal }
    return ($candFull.Equals($rootNorm, $cmp) -or $candFull.StartsWith($rootNorm + [System.IO.Path]::DirectorySeparatorChar, $cmp))
}

function Assert-SafeContainedPath {
    param([string]$RootPath, [string]$CandidatePath)
    Assert-NoReparseAncestors -CandidatePath $RootPath
    $rootNorm = (Resolve-PsFullPath -InputPath $RootPath).TrimEnd('\', '/')
    $candFull = Resolve-PsFullPath -InputPath $CandidatePath -BaseDir $rootNorm
    if (-not (Test-IsContainedUnder -RootPath $rootNorm -CandidatePath $candFull)) {
        throw "SECURITY BLOCKED: path '$CandidatePath' escapes root '$RootPath'."
    }
    $rel = $candFull.Substring($rootNorm.Length).TrimStart('\', '/')
    if ($rel) {
        $cur = $rootNorm
        foreach ($seg in ($rel -split '[\\/]+')) {
            $cur = Join-Path $cur $seg
            if ((Test-Path -LiteralPath $cur) -and (Test-IsReparsePoint -LiteralPath $cur)) {
                throw "SECURITY BLOCKED: symlink or junction component '$cur' rejected inside '$RootPath'."
            }
        }
    }
}

function Test-HealthyExistingFile {
    param([string]$Path)
    return (Test-Path -LiteralPath $Path -PathType Leaf) -and (-not (Test-IsReparsePoint -LiteralPath $Path)) -and ((Get-Item -LiteralPath $Path -Force).Length -gt 0)
}

function Invoke-PosixSystemTest {
    param([string]$Flag, [string]$LiteralPath)
    foreach ($testBin in @("/usr/bin/test", "/bin/test")) {
        if ((Test-Path -LiteralPath $testBin -PathType Leaf) -and (-not (Test-IsReparsePoint -LiteralPath $testBin))) {
            $psi = [System.Diagnostics.ProcessStartInfo]::new($testBin)
            $psi.UseShellExecute = $false
            $psi.RedirectStandardOutput = $true
            $psi.RedirectStandardError = $true
            [void]$psi.ArgumentList.Add($Flag)
            [void]$psi.ArgumentList.Add($LiteralPath)
            $p = [System.Diagnostics.Process]::Start($psi)
            $p.WaitForExit()
            return ($p.ExitCode -eq 0)
        }
    }
    throw "FAIL-CLOSED: POSIX /usr/bin/test or /bin/test not found."
}

function Resolve-TrustedPosixSystemUtility {
    param([string[]]$Candidates)
    foreach ($cand in $Candidates) {
        if (-not (Test-Path -LiteralPath $cand -PathType Leaf)) {
            continue
        }
        $target = $cand
        if (Test-IsReparsePoint -LiteralPath $cand) {
            $fi = [System.IO.FileInfo]::new($cand)
            $res = $fi.ResolveLinkTarget($true)
            if ($null -eq $res -or (-not (Test-Path -LiteralPath $res.FullName -PathType Leaf)) -or (Test-IsReparsePoint -LiteralPath $res.FullName)) {
                continue
            }
            $target = $res.FullName
        }
        if ($target.StartsWith("/bin/", [System.StringComparison]::Ordinal) -or
            $target.StartsWith("/usr/bin/", [System.StringComparison]::Ordinal) -or
            $target.StartsWith("/sbin/", [System.StringComparison]::Ordinal) -or
            $target.StartsWith("/usr/sbin/", [System.StringComparison]::Ordinal)) {
            return $target
        }
    }
    return ""
}

function Test-PosixWorldWritable {
    param([string]$LiteralPath)
    if ($IsWinPlatform -or (-not (Test-Path -LiteralPath $LiteralPath))) {
        return $false
    }
    $unixModeType = "System.IO.UnixFileMode" -as [type]
    if ($null -ne $unixModeType) {
        $getModeMethod = [System.IO.File].GetMethod("GetUnixFileMode", [type[]]@([string]))
        if ($null -ne $getModeMethod) {
            $modeVal = [int]$getModeMethod.Invoke($null, @($LiteralPath))
            return (($modeVal -band 2) -ne 0)
        }
    }
    # Directly invoke trusted system `ls` (resolving standard /bin -> /usr/bin or symlinked Debian/Fedora targets within system directories)
    $lsBin = Resolve-TrustedPosixSystemUtility -Candidates @("/usr/bin/ls", "/bin/ls")
    if (-not $lsBin) {
        throw "FAIL-CLOSED: no trusted /usr/bin/ls or /bin/ls utility available for POSIX world-writable check on '$LiteralPath'."
    }
    $psi = [System.Diagnostics.ProcessStartInfo]::new($lsBin)
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    $psi.Environment["LC_ALL"] = "C"
    [void]$psi.ArgumentList.Add("-ld")
    [void]$psi.ArgumentList.Add("--")
    [void]$psi.ArgumentList.Add($LiteralPath)
    $p = [System.Diagnostics.Process]::Start($psi)
    $outTask = $p.StandardOutput.ReadToEndAsync()
    $errTask = $p.StandardError.ReadToEndAsync()
    [System.Threading.Tasks.Task]::WaitAll(@($outTask, $errTask))
    $p.WaitForExit()
    if ($p.ExitCode -ne 0) {
        throw "FAIL-CLOSED: POSIX world-writable check failed for '$LiteralPath' ($($p.ExitCode)): $($errTask.GetAwaiter().GetResult().Trim())"
    }
    $modeOut = $outTask.GetAwaiter().GetResult().Trim()
    $modeTok = ($modeOut -split '\s+')[0]
    if ($modeTok.Length -lt 10) {
        throw "FAIL-CLOSED: unexpected POSIX ls -ld output for '$LiteralPath': '$modeOut'"
    }
    return ($modeTok[8] -ceq 'w')
}

function Test-PosixExecutableHook {
    param([string]$LiteralPath)
    if (-not (Test-HealthyExistingFile $LiteralPath)) {
        return $false
    }
    if ($IsWinPlatform) {
        return $true
    }
    $unixModeType = "System.IO.UnixFileMode" -as [type]
    if ($null -ne $unixModeType) {
        $getModeMethod = [System.IO.File].GetMethod("GetUnixFileMode", [type[]]@([string]))
        if ($null -ne $getModeMethod) {
            $modeVal = [int]$getModeMethod.Invoke($null, @($LiteralPath))
            return (($modeVal -band 73) -ne 0)
        }
    }
    return (Invoke-PosixSystemTest -Flag "-x" -LiteralPath $LiteralPath)
}

function Get-DiscoveredWorktreeRoots {
    param([string]$RepoPath)
    $roots = [System.Collections.Generic.List[string]]::new()
    if (-not (Test-Path -LiteralPath $RepoPath -PathType Container)) {
        return @()
    }
    $roots.Add((Resolve-PsFullPath -InputPath $RepoPath).TrimEnd('\', '/'))
    $dotGit = Join-Path $RepoPath ".git"
    if (-not (Test-Path -LiteralPath $dotGit) -or (Test-IsReparsePoint -LiteralPath $dotGit)) {
        return $roots.ToArray()
    }
    $candCommon = ""
    if (Test-Path -LiteralPath $dotGit -PathType Container) {
        $candCommon = (Resolve-PsFullPath -InputPath $dotGit).TrimEnd('\', '/')
    } elseif (Test-Path -LiteralPath $dotGit -PathType Leaf) {
        try {
            $firstLine = ([System.IO.File]::ReadAllText($dotGit, [System.Text.Encoding]::UTF8) -split "`r?`n")[0].Trim()
            if ($firstLine.StartsWith("gitdir:")) {
                $rawGd = $firstLine.Substring(7).Trim()
                if (-not ($IsWinPlatform -and ($rawGd.StartsWith("\\") -or $rawGd.StartsWith("//")))) {
                    $gdFull = (Resolve-PsFullPath -InputPath $rawGd -BaseDir $RepoPath).TrimEnd('\', '/')
                    Assert-NoReparseAncestors -CandidatePath $gdFull
                    $candCommon = $gdFull
                    $cdFile = Join-Path $gdFull "commondir"
                    if ((Test-Path -LiteralPath $cdFile -PathType Leaf) -and (-not (Test-IsReparsePoint -LiteralPath $cdFile))) {
                        $cdRel = ([System.IO.File]::ReadAllText($cdFile, [System.Text.Encoding]::UTF8) -split "`r?`n")[0].Trim()
                        if ($cdRel -and (-not ($IsWinPlatform -and ($cdRel.StartsWith("\\") -or $cdRel.StartsWith("//"))))) {
                            $candCommon = (Resolve-PsFullPath -InputPath $cdRel -BaseDir $gdFull).TrimEnd('\', '/')
                        }
                    }
                }
            }
        } catch {
            $candCommon = ""
        }
    }
    if ($candCommon -and (Test-Path -LiteralPath $candCommon -PathType Container)) {
        try {
            Assert-NoReparseAncestors -CandidatePath $candCommon
            if (([System.IO.Path]::GetFileName($candCommon)).Equals(".git", [System.StringComparison]::OrdinalIgnoreCase)) {
                $mainWt = [System.IO.Path]::GetDirectoryName($candCommon)
                if ($mainWt) {
                    $roots.Add($mainWt.TrimEnd('\', '/'))
                }
            }
            $wtDir = Join-Path $candCommon "worktrees"
            if ((Test-Path -LiteralPath $wtDir -PathType Container) -and (-not (Test-IsReparsePoint -LiteralPath $wtDir))) {
                foreach ($entry in Get-ChildItem -LiteralPath $wtDir -Directory -Force) {
                    $gdf = Join-Path $entry.FullName "gitdir"
                    if (Test-HealthyExistingFile $gdf) {
                        $gdTarget = ([System.IO.File]::ReadAllText($gdf, [System.Text.Encoding]::UTF8) -split "`r?`n")[0].Trim()
                        if ($gdTarget -and (-not ($IsWinPlatform -and ($gdTarget.StartsWith("\\") -or $gdTarget.StartsWith("//"))))) {
                            $gdTargetFull = Resolve-PsFullPath -InputPath $gdTarget -BaseDir $entry.FullName
                            $sibRoot = [System.IO.Path]::GetDirectoryName($gdTargetFull)
                            if ($sibRoot) {
                                $roots.Add($sibRoot.TrimEnd('\', '/'))
                            }
                        }
                    }
                }
            }
        } catch {
            # Fail-closed validation runs explicitly in Phase 0 below.
        }
    }
    return @($roots | Select-Object -Unique)
}

function Get-SanitizedTrustedPath {
    param([string[]]$ExcludedRoots)
    $cmp = if ($IsWinPlatform) { [System.StringComparison]::OrdinalIgnoreCase } else { [System.StringComparison]::Ordinal }
    $normExcluded = @()
    foreach ($er in $ExcludedRoots) {
        if (-not [string]::IsNullOrWhiteSpace($er)) {
            $normExcluded += (Resolve-PsFullPath -InputPath $er).TrimEnd('\', '/')
        }
    }
    $kept = @()
    $rawPath = if ($env:PATH) { $env:PATH } else { "" }
    foreach ($entry in ($rawPath -split [regex]::Escape([string][System.IO.Path]::PathSeparator))) {
        $trimmed = $entry.Trim().Trim('"')
        if ([string]::IsNullOrWhiteSpace($trimmed) -or $trimmed -in @(".", "./", ".\")) {
            continue
        }
        if ($IsWinPlatform -and ($trimmed.StartsWith("\\") -or $trimmed.StartsWith("//"))) {
            continue
        }
        if (-not [System.IO.Path]::IsPathRooted($trimmed)) {
            continue
        }
        if (-not (Test-Path -LiteralPath $trimmed -PathType Container)) {
            continue
        }
        try {
            Assert-NoReparseAncestors -CandidatePath $trimmed
        } catch {
            continue
        }
        if (Test-PosixWorldWritable -LiteralPath $trimmed) {
            continue
        }
        $fullDir = (Resolve-PsFullPath -InputPath $trimmed).TrimEnd('\', '/')
        $insideExcluded = $false
        foreach ($ex in $normExcluded) {
            if ($fullDir.Equals($ex, $cmp) -or $fullDir.StartsWith($ex + [System.IO.Path]::DirectorySeparatorChar, $cmp)) {
                $insideExcluded = $true
                break
            }
        }
        if (-not $insideExcluded) {
            $kept += $fullDir
        }
    }
    return ($kept -join [string][System.IO.Path]::PathSeparator)
}

function Resolve-TrustedExternalBinary {
    param([string[]]$Names, [string[]]$ExcludedRoots)
    $cleanPath = Get-SanitizedTrustedPath -ExcludedRoots $ExcludedRoots
    if ([string]::IsNullOrWhiteSpace($cleanPath)) {
        throw "SECURITY BLOCKED: no trusted external directories remain in PATH."
    }
    foreach ($dir in ($cleanPath -split [regex]::Escape([string][System.IO.Path]::PathSeparator))) {
        foreach ($name in $Names) {
            $ext = [System.IO.Path]::GetExtension($name).ToLowerInvariant()
            if ($IsWinPlatform -and $ext -in @(".bat", ".cmd")) {
                continue
            }
            $cand = Join-Path $dir $name
            if ((Test-Path -LiteralPath $cand -PathType Leaf) -and (-not (Test-IsReparsePoint -LiteralPath $cand)) -and (-not (Test-PosixWorldWritable -LiteralPath $cand))) {
                return [System.IO.Path]::GetFullPath($cand)
            }
        }
    }
    throw "FAIL-CLOSED: trusted external binary ($($Names -join ', ')) not found outside repository roots."
}

function Invoke-TrustedGit {
    param([string]$GitBin, [string]$TrustedPath, [string]$WorkDir, [string[]]$GitArgs)
    $psi = [System.Diagnostics.ProcessStartInfo]::new($GitBin)
    $psi.WorkingDirectory = $WorkDir
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    $psi.UseShellExecute = $false
    foreach ($a in @("-c", "core.quotepath=false", "-c", "core.fsmonitor=false", "-c", "core.sshCommand=false", "-C", $WorkDir)) { [void]$psi.ArgumentList.Add($a) }
    foreach ($a in $GitArgs) { [void]$psi.ArgumentList.Add($a) }
    $psi.Environment["PATH"] = $TrustedPath
    if ($IsWinPlatform) {
        $psi.Environment["NoDefaultCurrentDirectoryInExePath"] = "1"
    }
    foreach ($gitVar in @("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES")) {
        [void]$psi.Environment.Remove($gitVar)
    }
    $proc = [System.Diagnostics.Process]::Start($psi)
    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    [System.Threading.Tasks.Task]::WaitAll(@($stdoutTask, $stderrTask))
    $proc.WaitForExit()
    $stdout = $stdoutTask.GetAwaiter().GetResult()
    $stderr = $stderrTask.GetAwaiter().GetResult()
    return [pscustomobject]@{
        ExitCode = $proc.ExitCode
        StdOut   = $stdout
        StdErr   = $stderr
    }
}

function Set-PosixExecutableBit {
    param([string]$LiteralPath, [string[]]$ExcludedRoots)
    if (-not $IsWinPlatform) {
        $unixModeType = "System.IO.UnixFileMode" -as [type]
        $setModeMethod = if ($null -ne $unixModeType) { [System.IO.File].GetMethod("SetUnixFileMode", [type[]]@([string], $unixModeType)) } else { $null }
        if ($null -ne $setModeMethod) {
            $modeObj = [Enum]::ToObject($unixModeType, 493)
            [void]$setModeMethod.Invoke($null, @($LiteralPath, $modeObj))
        } else {
            $chmodBin = Resolve-TrustedExternalBinary -Names @("chmod") -ExcludedRoots $ExcludedRoots
            & $chmodBin +x -- $LiteralPath
            if ($LASTEXITCODE -ne 0) {
                throw "FAIL-CLOSED: chmod +x failed on '$LiteralPath'."
            }
        }
    }
}

function Get-Utf8Sha256Hex {
    param([string]$Text)
    $bytes = [System.Text.UTF8Encoding]::new($false).GetBytes($Text.Replace("`r`n", "`n"))
    $hashBytes = [System.Security.Cryptography.SHA256]::HashData($bytes)
    return ([System.BitConverter]::ToString($hashBytes)).Replace("-", "").ToUpperInvariant()
}

function Get-NormalizedUtf8FileSha256Hex {
    param([string]$LiteralPath)
    $rawBytes = [System.IO.File]::ReadAllBytes($LiteralPath)
    if ($rawBytes.Length -ge 4) {
        if (($rawBytes[0] -eq 0xFF -and $rawBytes[1] -eq 0xFE -and $rawBytes[2] -eq 0x00 -and $rawBytes[3] -eq 0x00) -or
            ($rawBytes[0] -eq 0x00 -and $rawBytes[1] -eq 0x00 -and $rawBytes[2] -eq 0xFE -and $rawBytes[3] -eq 0xFF)) {
            throw "SECURITY FAIL-CLOSED: UTF-32 BOM rejected in '$LiteralPath'."
        }
    }
    if ($rawBytes.Length -ge 2) {
        if (($rawBytes[0] -eq 0xFF -and $rawBytes[1] -eq 0xFE) -or ($rawBytes[0] -eq 0xFE -and $rawBytes[1] -eq 0xFF)) {
            throw "SECURITY FAIL-CLOSED: UTF-16 BOM rejected in '$LiteralPath'."
        }
    }
    $hasUtf8Bom = ($rawBytes.Length -ge 3 -and $rawBytes[0] -eq 0xEF -and $rawBytes[1] -eq 0xBB -and $rawBytes[2] -eq 0xBF)
    $strictUtf8 = [System.Text.UTF8Encoding]::new($false, $true)
    $offset = if ($hasUtf8Bom) { 3 } else { 0 }
    $decoded = $strictUtf8.GetString($rawBytes, $offset, $rawBytes.Length - $offset).Replace("`r`n", "`n")
    $normPayload = $strictUtf8.GetBytes($decoded)
    if ($hasUtf8Bom) {
        $combined = [byte[]]::new($normPayload.Length + 3)
        $combined[0] = 0xEF; $combined[1] = 0xBB; $combined[2] = 0xBF
        [System.Array]::Copy($normPayload, 0, $combined, 3, $normPayload.Length)
        $hashBytes = [System.Security.Cryptography.SHA256]::HashData($combined)
    } else {
        $hashBytes = [System.Security.Cryptography.SHA256]::HashData($normPayload)
    }
    return ([System.BitConverter]::ToString($hashBytes)).Replace("-", "").ToUpperInvariant()
}

function TryGet-NormalizedUtf8FileSha256Hex {
    param([string]$LiteralPath)
    try {
        return (Get-NormalizedUtf8FileSha256Hex -LiteralPath $LiteralPath)
    } catch {
        return $null
    }
}

function ConvertTo-PosixSingleQuoted {
    param([string]$Value)
    return "'" + $Value.Replace("'", "'""'""'") + "'"
}

function Resolve-ShebangSafePythonPath {
    param([string]$PythonPath)
    $posixPy = $PythonPath.Replace('\', '/')
    if (-not $posixPy.Contains(" ")) {
        return $posixPy
    }
    if ($IsWinPlatform) {
        try {
            if (-not ("SmardWin32ShortPath" -as [type])) {
                Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class SmardWin32ShortPath {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern uint GetShortPathNameW(string lpszLongPath, StringBuilder lpszShortPath, uint cchBuffer);
}
"@
            }
            $sb = [System.Text.StringBuilder]::new(1024)
            $len = [SmardWin32ShortPath]::GetShortPathNameW($PythonPath, $sb, [uint32]$sb.Capacity)
            if ($len -gt 0 -and $len -lt $sb.Capacity) {
                $shortCand = $sb.ToString()
                if ((-not $shortCand.Contains(" ")) -and (Test-Path -LiteralPath $shortCand -PathType Leaf)) {
                    return $shortCand.Replace('\', '/')
                }
            }
        } catch {
            # Fall back to POSIX /bin/sh wrapper below when 8.3 names are unavailable.
        }
    }
    return ""
}

function Test-HasSmardManagedHookMarker {
    param([string]$LiteralPath)
    if (-not (Test-HealthyExistingFile $LiteralPath)) {
        return $false
    }
    try {
        $rawText = [System.IO.File]::ReadAllText($LiteralPath, [System.Text.Encoding]::UTF8)
        return $rawText.Contains("# SMARD_MANAGED_HOOK_V070")
    } catch {
        return $false
    }
}

function Test-IsSmardManagedHooksDir {
    param([string]$DirPath, [string]$CommonGitDir)
    if ([string]::IsNullOrWhiteSpace($DirPath)) {
        return $false
    }
    $normDir = (Resolve-PsFullPath -InputPath $DirPath).TrimEnd('\', '/')
    $cmpLocal = if ($IsWinPlatform) { [System.StringComparison]::OrdinalIgnoreCase } else { [System.StringComparison]::Ordinal }
    if (-not [string]::IsNullOrWhiteSpace($CommonGitDir)) {
        $normCommon = (Resolve-PsFullPath -InputPath $CommonGitDir).TrimEnd('\', '/')
        $mainSmardBin = (Resolve-PsFullPath -InputPath (Join-Path $normCommon "smard-hooks\bin")).TrimEnd('\', '/')
        if (Test-IsContainedUnder -RootPath $mainSmardBin -CandidatePath $normDir) {
            return $true
        }
        $wtBase = (Resolve-PsFullPath -InputPath (Join-Path $normCommon "worktrees")).TrimEnd('\', '/')
        if ((Test-Path -LiteralPath $wtBase -PathType Container) -and (-not (Test-IsReparsePoint -LiteralPath $wtBase))) {
            foreach ($wtItem in Get-ChildItem -LiteralPath $wtBase -Directory -Force) {
                $wtSmardBin = (Resolve-PsFullPath -InputPath (Join-Path $wtItem.FullName "smard-hooks\bin")).TrimEnd('\', '/')
                if (Test-IsContainedUnder -RootPath $wtSmardBin -CandidatePath $normDir) {
                    return $true
                }
            }
        }
        $relPrefix = $wtBase + [System.IO.Path]::DirectorySeparatorChar
        if ($normDir.StartsWith($relPrefix, $cmpLocal)) {
            $tail = $normDir.Substring($relPrefix.Length).Replace('\', '/')
            $isManagedTail = if ($IsWinPlatform) {
                ($tail -imatch '^[^/]+/smard-hooks/bin(/.*)?$')
            } else {
                ($tail -cmatch '^[^/]+/smard-hooks/bin(/.*)?$')
            }
            if ($isManagedTail) {
                return $true
            }
        }
    }
    if ((Test-Path -LiteralPath $normDir -PathType Container) -and (-not (Test-IsReparsePoint -LiteralPath $normDir))) {
        foreach ($probeStage in @("pre-commit", "pre-push")) {
            if (Test-HasSmardManagedHookMarker -LiteralPath (Join-Path $normDir $probeStage)) {
                return $true
            }
        }
    }
    return $false
}

function Write-AtomicContent {
    param(
        [string]$RootGuard,
        [string]$Destination,
        [string]$Content,
        [switch]$Executable,
        [bool]$AllowOverwrite = $true,
        [string[]]$ExcludedRoots
    )
    $destFull = Resolve-PsFullPath -InputPath $Destination -BaseDir $RootGuard
    Assert-SafeContainedPath -RootPath $RootGuard -CandidatePath $destFull
    $parentFull = [System.IO.Path]::GetDirectoryName($destFull)
    if (-not (Test-Path -LiteralPath $parentFull)) {
        New-Item -ItemType Directory -Path $parentFull -Force | Out-Null
    }
    Assert-SafeContainedPath -RootPath $RootGuard -CandidatePath $parentFull
    $normalizedBytes = [System.Text.UTF8Encoding]::new($false).GetBytes($Content.Replace("`r`n", "`n"))

    $tmp = Join-Path $parentFull (".$([System.IO.Path]::GetFileName($destFull)).tmp.$PID.$([Guid]::NewGuid().ToString('N').Substring(0, 10))")
    $fs = [System.IO.FileStream]::new($tmp, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try {
        $fs.Write($normalizedBytes, 0, $normalizedBytes.Length)
        $fs.Flush($true)
    } finally {
        $fs.Dispose()
    }
    try {
        if ($Executable) {
            Set-PosixExecutableBit -LiteralPath $tmp -ExcludedRoots $ExcludedRoots
        }
        Assert-SafeContainedPath -RootPath $RootGuard -CandidatePath $tmp
        Assert-SafeContainedPath -RootPath $RootGuard -CandidatePath $destFull
        [System.IO.File]::Move($tmp, $destFull, $AllowOverwrite)
        Assert-SafeContainedPath -RootPath $RootGuard -CandidatePath $destFull
        if ($Executable) {
            Set-PosixExecutableBit -LiteralPath $destFull -ExcludedRoots $ExcludedRoots
        }
    } catch {
        if (Test-Path -LiteralPath $tmp) {
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        }
        throw
    }
}

function Copy-AtomicFile {
    param([string]$RootGuard, [string]$Source, [string]$Destination, [switch]$Executable, [bool]$AllowOverwrite = $true, [string[]]$ExcludedRoots)
    Assert-NoReparseAncestors -CandidatePath $Source
    if (Test-IsReparsePoint -LiteralPath $Source) {
        throw "SECURITY BLOCKED: refusing to copy symlink or junction source '$Source'."
    }
    $destFull = Resolve-PsFullPath -InputPath $Destination -BaseDir $RootGuard
    Assert-SafeContainedPath -RootPath $RootGuard -CandidatePath $destFull
    if ((-not $AllowOverwrite) -and ((Test-Path -LiteralPath $destFull) -or (Test-IsReparsePoint -LiteralPath $destFull))) {
        throw "SECURITY BLOCKED: refusing to overwrite pre-existing path '$destFull' without explicit override."
    }
    $parentFull = [System.IO.Path]::GetDirectoryName($destFull)
    if (-not (Test-Path -LiteralPath $parentFull)) {
        New-Item -ItemType Directory -Path $parentFull -Force | Out-Null
    }
    Assert-SafeContainedPath -RootPath $RootGuard -CandidatePath $parentFull
    $tmp = Join-Path $parentFull (".$([System.IO.Path]::GetFileName($destFull)).tmp.$PID.$([Guid]::NewGuid().ToString('N').Substring(0, 10))")
    $srcBytes = [System.IO.File]::ReadAllBytes($Source)
    $fs = [System.IO.FileStream]::new($tmp, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try {
        $fs.Write($srcBytes, 0, $srcBytes.Length)
        $fs.Flush($true)
    } finally {
        $fs.Dispose()
    }
    try {
        if ($Executable) {
            Set-PosixExecutableBit -LiteralPath $tmp -ExcludedRoots $ExcludedRoots
        }
        Assert-SafeContainedPath -RootPath $RootGuard -CandidatePath $tmp
        Assert-SafeContainedPath -RootPath $RootGuard -CandidatePath $destFull
        [System.IO.File]::Move($tmp, $destFull, $AllowOverwrite)
        Assert-SafeContainedPath -RootPath $RootGuard -CandidatePath $destFull
        if ($Executable) {
            Set-PosixExecutableBit -LiteralPath $destFull -ExcludedRoots $ExcludedRoots
        }
    } catch {
        if (Test-Path -LiteralPath $tmp) {
            Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        }
        throw
    }
}

function Get-CanonicalManagedHookContent {
    param([string]$HookTemplateText, [string]$Stage)
    return $HookTemplateText.Replace("`r`n", "`n").Replace("[pre-commit]", "[$Stage]").Replace(" pre-commit ", " $Stage ")
}

function Convert-StarterLinks {
    param([string]$Content, [string]$RelativePrefixToTemplates)
    $rewritten = [regex]::Replace(
        $Content,
        '\]\((\d{2}-[A-Za-z0-9_-]+\.md)\)',
        { param($m) "]($RelativePrefixToTemplates/$($m.Groups[1].Value))" }
    )
    $rewritten = $rewritten.Replace(
        "assets/conformance-checkup-tick-form.html",
        "$RelativePrefixToTemplates/assets/conformance-checkup-tick-form.html"
    )
    return $rewritten
}

# ==============================================================================
# PHASE 0: COMPLETE READ-ONLY PRE-FLIGHT VALIDATION (ZERO TARGET MUTATIONS)
# ==============================================================================
if ($HooksOnly -and (-not $InitGitHook)) {
    throw "FAIL-CLOSED: -HooksOnly cannot be combined with -InitGitHook:`$false."
}

Assert-NoReparseAncestors -CandidatePath $FlowRoot
Assert-SafeContainedPath -RootPath $FlowRoot -CandidatePath $TplSrc
if (-not (Test-Path -LiteralPath $TplSrc -PathType Container)) {
    throw "FAIL-CLOSED: v0.7.0 templates directory not found at $TplSrc"
}
$allSrcMdTemplates = @(Get-ChildItem -LiteralPath $TplSrc -Filter "*.md" -File -Force | Sort-Object Name)
$srcMdTemplates = @($allSrcMdTemplates | Where-Object { $_.Name -match '^(?:0[1-9]|1[0-9]|2[0-5])-' })
$extMdTemplates = @($allSrcMdTemplates | Where-Object { $_.Name -in @("26-RISK-RAID-CONSTRAINTS.md", "27-SUNSET-MIGRATION.md") })
if ($extMdTemplates.Count -ne ($allSrcMdTemplates.Count - $srcMdTemplates.Count)) {
    throw "FAIL-CLOSED: unexpected template filename outside 01-..25- core or 26-..27- v0.9.0 extensions in '$TplSrc'."
}
foreach ($extTpl in $extMdTemplates) {
    Assert-SafeContainedPath -RootPath $FlowRoot -CandidatePath $extTpl.FullName
}
if ($srcMdTemplates.Count -ne 25) {
    throw "FAIL-CLOSED: expected exact 25 v0.7.0 Markdown templates in '$TplSrc', found $($srcMdTemplates.Count)."
}
for ($idx = 0; $idx -lt 25; $idx++) {
    $expectedPrefix = "{0:D2}-" -f ($idx + 1)
    if (-not $srcMdTemplates[$idx].Name.StartsWith($expectedPrefix, [System.StringComparison]::Ordinal)) {
        throw "FAIL-CLOSED: v0.7.0 template ordering mismatch at index $idx (expected prefix '$expectedPrefix', got '$($srcMdTemplates[$idx].Name)')."
    }
    Assert-SafeContainedPath -RootPath $FlowRoot -CandidatePath $srcMdTemplates[$idx].FullName
}
if (($srcMdTemplates[0].Name -ne "01-INTENT.md") -or ($srcMdTemplates[24].Name -ne "25-PASSAGE-HANDOFF.md")) {
    throw "FAIL-CLOSED: canonical template chain endpoints 01-INTENT.md .. 25-PASSAGE-HANDOFF.md missing in '$TplSrc'."
}

$tplTickFormSrc = Join-Path $TplSrc "assets\conformance-checkup-tick-form.html"
Assert-SafeContainedPath -RootPath $FlowRoot -CandidatePath $tplTickFormSrc
if (-not (Test-HealthyExistingFile $tplTickFormSrc)) {
    throw "FAIL-CLOSED: missing interactive conformance tick-form asset at '$tplTickFormSrc'."
}

$hookRuntimeRelFiles = @(
    @{ Rel = "scripts\check_guardrails.py"; Leaf = "check_guardrails.py" },
    @{ Rel = "scripts\dual_reviewer.py"; Leaf = "dual_reviewer.py" },
    @{ Rel = "scripts\run_git_hook.py"; Leaf = "run_git_hook.py" }
)
$managedRuntimeFiles = @(
    "scripts\check_guardrails.py",
    "scripts\dual_reviewer.py",
    "scripts\run_git_hook.py",
    "scripts\hooks\block_agent_draft_promotion.py",
    ".smard-drift-policy.json",
    "spec_governor\catalog.json",
    "spec_governor\indexer.py",
    "spec_governor\resolve.py",
    "spec_governor\guards_doc_ui.py",
    "spec_governor\guards_code_runtime.py",
    "spec_governor\v090_guards.py",
    ".github\workflows\pr-deterministic-gate.yml",
    "tests\verify_templates_v2.py"
)
foreach ($reqRel in ($managedRuntimeFiles + @(".githooks\pre-commit", ".githooks\pre-push"))) {
    $reqAbs = Join-Path $FlowRoot $reqRel
    Assert-SafeContainedPath -RootPath $FlowRoot -CandidatePath $reqAbs
    if (-not (Test-HealthyExistingFile $reqAbs)) {
        throw "FAIL-CLOSED: required bootstrap runtime artifact missing in SMard-Agent-Flow source: $reqAbs"
    }
}

$starterFiles = @(
    @{ Src = "docs\production-workflow\templates-v2\14-ADR-MADR.md"; Dst = "docs\decisions\ADR-TEMPLATE.md"; RelTpl = "../../TEMPLATES/v0.7.0" },
    @{ Src = "docs\production-workflow\templates-v2\16-SPEC-NATIVE.md"; Dst = "docs\specs\SPEC-TEMPLATE.md"; RelTpl = "../../TEMPLATES/v0.7.0" },
    @{ Src = "docs\production-workflow\templates-v2\17-REQUIREMENT-GAP.md"; Dst = "REQUIREMENT.md"; RelTpl = "TEMPLATES/v0.7.0" },
    @{ Src = "docs\production-workflow\templates-v2\20-PULL-REQUEST-TEMPLATE.md"; Dst = ".github\PULL_REQUEST_TEMPLATE.md"; RelTpl = "../TEMPLATES/v0.7.0" },
    @{ Src = "docs\production-workflow\templates-v2\22-CONFORMANCE-CHECKUP.md"; Dst = "CONFORMANCE-CHECKUP-R01.md"; RelTpl = "TEMPLATES/v0.7.0" },
    @{ Src = "docs\production-workflow\templates-v2\23-BUG-TRIAGE-LEDGER.md"; Dst = "BUG-TRIAGE-LEDGER.md"; RelTpl = "TEMPLATES/v0.7.0"; StripExampleRows = $true },
    @{ Src = "docs\production-workflow\templates-v2\assets\conformance-checkup-tick-form.html"; Dst = "work\conformance-checkup-tick-form.html"; RawCopy = $true },
    @{ Src = "templates\NEWS.md"; Dst = "NEWS.md"; ProjectSlugSub = $true }
)
foreach ($stItem in $starterFiles) {
    $stSrc = Join-Path $FlowRoot $stItem.Src
    Assert-SafeContainedPath -RootPath $FlowRoot -CandidatePath $stSrc
    if (-not (Test-HealthyExistingFile $stSrc)) {
        throw "FAIL-CLOSED: required starter template source missing: $stSrc"
    }
}

Assert-NoReparseAncestors -CandidatePath $TargetRepoFull
$DiscoveredTargetWorktrees = @(Get-DiscoveredWorktreeRoots -RepoPath $TargetRepoFull)
$DiscoveredFlowWorktrees = @(Get-DiscoveredWorktreeRoots -RepoPath $FlowRoot)
$ExcludedExecRoots = @($TargetRepoFull, $FlowRoot, $PsBaseDir) + $DiscoveredTargetWorktrees + $DiscoveredFlowWorktrees
$TrustedPath = Get-SanitizedTrustedPath -ExcludedRoots $ExcludedExecRoots
$GitNames = if ($IsWinPlatform) { @("git.exe") } else { @("git") }
$PyNames = if ($IsWinPlatform) {
    @("python3.exe", "python.exe")
} else {
    @("python3.14", "python3.13", "python3.12", "python3.11", "python3.10", "python3")
}
$TrustedGitBin = ""
$TrustedPythonRaw = ""
$TrustedPythonBin = ""
$ShebangPythonBin = ""

$baseHookTemplateText = [System.IO.File]::ReadAllText((Join-Path $FlowRoot ".githooks\pre-commit"), [System.Text.Encoding]::UTF8).Replace("`r`n", "`n")

$targetPreExisted = Test-Path -LiteralPath $TargetRepoFull
$isGitRepo = $false
$hasSiblingWorktrees = $false
$worktreeConfigEnabled = $false
$commonDir = ""
$worktreeGitDir = ""
$worktreeSlug = "main"
$alreadyBoundSmardHooks = $false
$prevHooksPath = ""
$resolvedPrevHooksDir = ""
$inheritedLegacyVaultDir = ""
$runtimeAlreadyMatched = @{}

if ($targetPreExisted) {
    if (Test-IsReparsePoint -LiteralPath $TargetRepoFull) {
        throw "SECURITY BLOCKED: TargetRepo '$TargetRepoFull' must not be a symlink or junction."
    }

    if (-not $HooksOnly) {
        foreach ($relRt in $managedRuntimeFiles) {
            $srcRt = Join-Path $FlowRoot $relRt
            $dstRt = Join-Path $TargetRepoFull $relRt
            Assert-SafeContainedPath -RootPath $TargetRepoFull -CandidatePath $dstRt
            if (Test-Path -LiteralPath $dstRt) {
                if (-not (Test-Path -LiteralPath $dstRt -PathType Leaf)) {
                    throw "SECURITY FAIL-CLOSED: runtime destination '$dstRt' exists and is not a regular file."
                }
                $dstHash = TryGet-NormalizedUtf8FileSha256Hex $dstRt
                if (($null -eq $dstHash) -or ((Get-NormalizedUtf8FileSha256Hex $srcRt) -ne $dstHash)) {
                    if (-not $ForceOverwriteRuntime) {
                        throw "SECURITY FAIL-CLOSED: existing '$dstRt' differs from canonical SMard-Agent-Flow runtime (pass -ForceOverwriteRuntime after auditing to replace)."
                    }
                } else {
                    $runtimeAlreadyMatched[$relRt] = $true
                }
            }
        }
    }

    $gitMarker = Join-Path $TargetRepoFull ".git"
    if (Test-Path -LiteralPath $gitMarker) {
        if (Test-IsReparsePoint -LiteralPath $gitMarker) {
            throw "SECURITY BLOCKED: '$gitMarker' is a symlink or junction."
        }
        $TrustedGitBin = Resolve-TrustedExternalBinary -Names $GitNames -ExcludedRoots $ExcludedExecRoots
        if ($InitGitHook) {
            $TrustedPythonRaw = Resolve-TrustedExternalBinary -Names $PyNames -ExcludedRoots $ExcludedExecRoots
            $TrustedPythonBin = $TrustedPythonRaw.Replace('\', '/')
            $ShebangPythonBin = Resolve-ShebangSafePythonPath -PythonPath $TrustedPythonRaw
        }
        $topRes = Invoke-TrustedGit -GitBin $TrustedGitBin -TrustedPath $TrustedPath -WorkDir $TargetRepoFull -GitArgs @("rev-parse", "--show-toplevel")
        if ($topRes.ExitCode -ne 0 -or [string]::IsNullOrWhiteSpace($topRes.StdOut)) {
            throw "FAIL-CLOSED: unable to verify Git toplevel for '$TargetRepoFull': $($topRes.StdErr.Trim())"
        }
        $topFull = (Resolve-PsFullPath -InputPath $topRes.StdOut.Trim() -BaseDir $TargetRepoFull).TrimEnd('\', '/')
        $cmp = if ($IsWinPlatform) { [System.StringComparison]::OrdinalIgnoreCase } else { [System.StringComparison]::Ordinal }
        if (-not $topFull.Equals($TargetRepoFull, $cmp)) {
            throw "SECURITY BLOCKED: TargetRepo '$TargetRepoFull' is not the Git toplevel ('$topFull')."
        }

        $gdRes = Invoke-TrustedGit -GitBin $TrustedGitBin -TrustedPath $TrustedPath -WorkDir $TargetRepoFull -GitArgs @("rev-parse", "--git-dir")
        $cdRes = Invoke-TrustedGit -GitBin $TrustedGitBin -TrustedPath $TrustedPath -WorkDir $TargetRepoFull -GitArgs @("rev-parse", "--git-common-dir")
        if ($gdRes.ExitCode -ne 0 -or $cdRes.ExitCode -ne 0 -or [string]::IsNullOrWhiteSpace($cdRes.StdOut)) {
            throw "FAIL-CLOSED: unable to resolve git-dir / git-common-dir in '$TargetRepoFull'."
        }
        $worktreeGitDir = (Resolve-PsFullPath -InputPath $gdRes.StdOut.Trim() -BaseDir $TargetRepoFull).TrimEnd('\', '/')
        $commonDir = (Resolve-PsFullPath -InputPath $cdRes.StdOut.Trim() -BaseDir $TargetRepoFull).TrimEnd('\', '/')
        Assert-NoReparseAncestors -CandidatePath $worktreeGitDir
        Assert-NoReparseAncestors -CandidatePath $commonDir

        foreach ($cfgCheck in @((Join-Path $commonDir "config"), (Join-Path $worktreeGitDir "config.worktree"))) {
            if ((Test-Path -LiteralPath $cfgCheck) -and (Test-IsReparsePoint -LiteralPath $cfgCheck)) {
                throw "SECURITY BLOCKED: Git configuration file '$cfgCheck' is a symlink or junction."
            }
        }

        $wtRoot = Join-Path $commonDir "worktrees"
        if ((Test-Path -LiteralPath $wtRoot -PathType Container) -and (@(Get-ChildItem -LiteralPath $wtRoot -Directory -Force).Count -gt 0)) {
            $hasSiblingWorktrees = $true
        }

        if (Test-Path -LiteralPath $gitMarker -PathType Container) {
            $expectedDotGit = (Resolve-PsFullPath -InputPath $gitMarker).TrimEnd('\', '/')
            if (-not $commonDir.Equals($expectedDotGit, $cmp) -or -not $worktreeGitDir.Equals($expectedDotGit, $cmp)) {
                throw "SECURITY BLOCKED: git-dir '$worktreeGitDir' / git-common-dir '$commonDir' mismatch '$expectedDotGit'."
            }
        } else {
            # Support both linked worktrees ($worktreeGitDir != $commonDir) AND submodules / `--separate-git-dir` ($worktreeGitDir == $commonDir)
            $ptrLine = ([System.IO.File]::ReadAllText($gitMarker, [System.Text.Encoding]::UTF8) -split "`r?`n")[0].Trim()
            if (-not $ptrLine.StartsWith("gitdir:")) {
                throw "SECURITY BLOCKED: malformed '.git' pointer file '$gitMarker'."
            }
            $ptrTarget = (Resolve-PsFullPath -InputPath $ptrLine.Substring(7).Trim() -BaseDir $TargetRepoFull).TrimEnd('\', '/')
            if (-not $ptrTarget.Equals($worktreeGitDir, $cmp)) {
                throw "SECURITY BLOCKED: '.git' pointer '$ptrTarget' does not match resolved git-dir '$worktreeGitDir'."
            }
            if (-not $worktreeGitDir.Equals($commonDir, $cmp)) {
                $hasSiblingWorktrees = $true
                $ownedByCommon = $false
                $expectedGitFile = (Resolve-PsFullPath -InputPath $gitMarker).TrimEnd('\', '/')
                if ((Test-Path -LiteralPath $wtRoot -PathType Container) -and (-not (Test-IsReparsePoint -LiteralPath $wtRoot))) {
                    foreach ($wtEntry in Get-ChildItem -LiteralPath $wtRoot -Directory -Force) {
                        $entryFull = (Resolve-PsFullPath -InputPath $wtEntry.FullName).TrimEnd('\', '/')
                        if (-not $entryFull.Equals($worktreeGitDir, $cmp)) {
                            continue
                        }
                        $gdf = Join-Path $wtEntry.FullName "gitdir"
                        if (Test-HealthyExistingFile $gdf) {
                            $gdVal = ([System.IO.File]::ReadAllText($gdf, [System.Text.Encoding]::UTF8) -split "`r?`n")[0].Trim()
                            if ($gdVal) {
                                $gdFull = (Resolve-PsFullPath -InputPath $gdVal -BaseDir $wtEntry.FullName).TrimEnd('\', '/')
                                if ($gdFull.Equals($expectedGitFile, $cmp)) {
                                    $ownedByCommon = $true
                                    $worktreeSlug = $wtEntry.Name
                                    break
                                }
                            }
                        }
                    }
                }
                if (-not $ownedByCommon) {
                    throw "SECURITY BLOCKED: '.git' pointer in '$TargetRepoFull' does not match its registered '$commonDir/worktrees/<entry>' directory."
                }
            }
        }
        $isGitRepo = $true

        $wtCfgRes = Invoke-TrustedGit -GitBin $TrustedGitBin -TrustedPath $TrustedPath -WorkDir $TargetRepoFull -GitArgs @("config", "--bool", "--get", "extensions.worktreeConfig")
        if ($wtCfgRes.ExitCode -eq 0 -and $wtCfgRes.StdOut.Trim() -eq "true") {
            $worktreeConfigEnabled = $true
        }

        $expectedSmardBin = (Resolve-PsFullPath -InputPath (Join-Path $worktreeGitDir "smard-hooks\bin")).TrimEnd('\', '/')
        $hpRes = Invoke-TrustedGit -GitBin $TrustedGitBin -TrustedPath $TrustedPath -WorkDir $TargetRepoFull -GitArgs @("config", "--get", "core.hooksPath")
        if ($hpRes.ExitCode -eq 0 -and (-not [string]::IsNullOrWhiteSpace($hpRes.StdOut))) {
            $hpVal = $hpRes.StdOut.Trim()
            $candPrev = (Resolve-PsFullPath -InputPath $hpVal -BaseDir $TargetRepoFull).TrimEnd('\', '/')
            Assert-NoReparseAncestors -CandidatePath $candPrev
            if ($candPrev.Equals($expectedSmardBin, $cmp)) {
                $alreadyBoundSmardHooks = $true
            } elseif ($hpVal -in @(".githooks", "./.githooks", ".\.githooks")) {
                $allManaged = $true
                if (Test-Path -LiteralPath $candPrev -PathType Container) {
                    foreach ($hItem in Get-ChildItem -LiteralPath $candPrev -Force) {
                        if ($hItem.PSIsContainer -or (Test-IsReparsePoint -LiteralPath $hItem.FullName) -or ($hItem.Name -notin $AllGitHookStages)) {
                            $allManaged = $false
                            break
                        }
                        $expectedWrap = Get-CanonicalManagedHookContent -HookTemplateText $baseHookTemplateText -Stage $hItem.Name
                        $hHash = TryGet-NormalizedUtf8FileSha256Hex $hItem.FullName
                        if (($null -eq $hHash) -or ((Get-Utf8Sha256Hex $expectedWrap) -ne $hHash)) {
                            $allManaged = $false
                            break
                        }
                    }
                }
                if ($allManaged) {
                    $alreadyBoundSmardHooks = $true
                } else {
                    $prevHooksPath = $hpVal
                    $resolvedPrevHooksDir = $candPrev
                }
            } elseif (Test-IsSmardManagedHooksDir -DirPath $candPrev -CommonGitDir $commonDir) {
                $candLeaf = Split-Path -Leaf $candPrev
                $candParent = Split-Path -Parent $candPrev
                if ($candLeaf.Equals("bin", $cmp) -and (-not [string]::IsNullOrWhiteSpace($candParent)) -and (Split-Path -Leaf $candParent).Equals("smard-hooks", $cmp)) {
                    $siblingChainFile = Join-Path $candParent "chained-hooks.json"
                    $sibPrevRaw = ""
                    if (Test-HealthyExistingFile $siblingChainFile) {
                        try {
                            $sibChain = [System.IO.File]::ReadAllText($siblingChainFile, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
                            if ($sibChain.previous_hooks_dir -and (-not [string]::IsNullOrWhiteSpace([string]$sibChain.previous_hooks_dir))) {
                                $sibPrevRaw = [string]$sibChain.previous_hooks_dir
                            }
                        } catch {
                            $sibPrevRaw = ""
                        }
                    }
                    if ($sibPrevRaw) {
                        $sibPrevBase = if (Test-Path -LiteralPath (Split-Path -Parent $commonDir) -PathType Container) { Split-Path -Parent $commonDir } else { $TargetRepoFull }
                        $sibPrevResolved = (Resolve-PsFullPath -InputPath $sibPrevRaw -BaseDir $sibPrevBase).TrimEnd('\', '/')
                        Assert-NoReparseAncestors -CandidatePath $sibPrevResolved
                        if (-not (Test-IsSmardManagedHooksDir -DirPath $sibPrevResolved -CommonGitDir $commonDir)) {
                            $prevHooksPath = $sibPrevRaw
                            $resolvedPrevHooksDir = $sibPrevResolved
                        }
                    }
                    $siblingLegacyDir = Join-Path $candParent "legacy"
                    if ((Test-Path -LiteralPath $siblingLegacyDir -PathType Container) -and (-not (Test-IsReparsePoint -LiteralPath $siblingLegacyDir)) -and (Test-IsContainedUnder -RootPath $commonDir -CandidatePath $siblingLegacyDir)) {
                        $inheritedLegacyVaultDir = $siblingLegacyDir
                    }
                }
            } else {
                $prevHooksPath = $hpVal
                $resolvedPrevHooksDir = $candPrev
            }
        }
    }

    if (-not $HooksOnly -and $InitGitHook) {
        $existingGithooksDir = Join-Path $TargetRepoFull ".githooks"
        if (Test-Path -LiteralPath $existingGithooksDir) {
            Assert-SafeContainedPath -RootPath $TargetRepoFull -CandidatePath $existingGithooksDir
            foreach ($entry in Get-ChildItem -LiteralPath $existingGithooksDir -Force) {
                if (Test-IsReparsePoint -LiteralPath $entry.FullName) {
                    throw "SECURITY BLOCKED: symlink or junction '$($entry.FullName)' rejected inside .githooks."
                }
                if ($entry.PSIsContainer -or ($entry.Name -notin $AllGitHookStages)) {
                    if (-not $ForceOverwriteRuntime) {
                        throw "SECURITY FAIL-CLOSED: unverified entry '.githooks/$($entry.Name)' present; audit/remove it or pass -ForceOverwriteRuntime."
                    }
                    continue
                }
                $expectedWrapper = Get-CanonicalManagedHookContent -HookTemplateText $baseHookTemplateText -Stage $entry.Name
                $curHash = TryGet-NormalizedUtf8FileSha256Hex $entry.FullName
                $matchesCanonical = (($null -ne $curHash) -and ((Get-Utf8Sha256Hex $expectedWrapper) -eq $curHash))
                if ((-not $matchesCanonical) -and (-not $ForceOverwriteRuntime)) {
                    throw "SECURITY FAIL-CLOSED: existing '.githooks/$($entry.Name)' differs from canonical managed wrapper (audit or pass -ForceOverwriteRuntime)."
                }
            }
        }
    }
}

if ($HooksOnly -and (-not $isGitRepo)) {
    throw "FAIL-CLOSED: -HooksOnly requires TargetRepo '$TargetRepoFull' to be an initialized Git repository."
}

$preservedTemplates = @()
$tplCount = 0

if (-not $HooksOnly) {
    # ==============================================================================
    # PHASE 1: DIRECTORY & TEMPLATE DEPLOYMENT (POST PRE-FLIGHT CLEARANCE)
    # ==============================================================================
    if (-not (Test-Path -LiteralPath $TargetRepoFull)) {
        New-Item -ItemType Directory -Path $TargetRepoFull -Force | Out-Null
    }
    $TargetRepo = (Resolve-PsFullPath -InputPath (Resolve-Path -LiteralPath $TargetRepoFull).Path).TrimEnd('\', '/')

    $dirs = @(
        "docs\decisions",
        "docs\requirements",
        "docs\explorations",
        "docs\specs",
        "docs\deliveries",
        "docs\plans",
        "TEMPLATES\v0.7.0\assets",
        "assets",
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
        Assert-SafeContainedPath -RootPath $TargetRepo -CandidatePath $full
        if (-not (Test-Path -LiteralPath $full)) {
            New-Item -ItemType Directory -Path $full -Force | Out-Null
        }
        Assert-SafeContainedPath -RootPath $TargetRepo -CandidatePath $full
    }

    $tplDest = Join-Path $TargetRepo "TEMPLATES\v0.7.0"
    foreach ($srcFile in ($srcMdTemplates + $extMdTemplates)) {
        $dstFile = Join-Path $tplDest $srcFile.Name
        Assert-SafeContainedPath -RootPath $TargetRepo -CandidatePath $dstFile
        if (Test-HealthyExistingFile $dstFile) {
            $dstTplHash = TryGet-NormalizedUtf8FileSha256Hex $dstFile
            $sameHash = (($null -ne $dstTplHash) -and ((Get-NormalizedUtf8FileSha256Hex $srcFile.FullName) -eq $dstTplHash))
            if (-not $sameHash -and -not $ForceOverwriteTemplates) {
                $preservedTemplates += $srcFile.Name
                continue
            }
        }
        Copy-AtomicFile -RootGuard $TargetRepo -Source $srcFile.FullName -Destination $dstFile -ExcludedRoots $ExcludedExecRoots
    }

    $tplAssetsSrc = Join-Path $TplSrc "assets"
    foreach ($assetFile in Get-ChildItem -LiteralPath $tplAssetsSrc -File -Force) {
        $dstAsset = Join-Path (Join-Path $tplDest "assets") $assetFile.Name
        Assert-SafeContainedPath -RootPath $TargetRepo -CandidatePath $dstAsset
        if ((Test-HealthyExistingFile $dstAsset) -and -not $ForceOverwriteTemplates) {
            $dstAssetHash = TryGet-NormalizedUtf8FileSha256Hex $dstAsset
            $sameAsset = (($null -ne $dstAssetHash) -and ((Get-NormalizedUtf8FileSha256Hex $assetFile.FullName) -eq $dstAssetHash))
            if (-not $sameAsset) {
                $preservedTemplates += "assets/$($assetFile.Name)"
                continue
            }
        }
        Copy-AtomicFile -RootGuard $TargetRepo -Source $assetFile.FullName -Destination $dstAsset -ExcludedRoots $ExcludedExecRoots
    }
    $docAssetsSrc = Join-Path $FlowRoot "docs\assets"
    if (Test-Path -LiteralPath $docAssetsSrc -PathType Container) {
        $rootAssetsDst = Join-Path $TargetRepo "assets"
        foreach ($pngFile in Get-ChildItem -LiteralPath $docAssetsSrc -Filter "v2-docs-production-workflow-templates-v2-*.png" -File -Force) {
            $dstPng = Join-Path $rootAssetsDst $pngFile.Name
            Assert-SafeContainedPath -RootPath $TargetRepo -CandidatePath $dstPng
            if ((Test-HealthyExistingFile $dstPng) -and -not $ForceOverwriteTemplates) {
                continue
            }
            Copy-AtomicFile -RootGuard $TargetRepo -Source $pngFile.FullName -Destination $dstPng -AllowOverwrite $ForceOverwriteTemplates -ExcludedRoots $ExcludedExecRoots
        }
    }
    $tplCount = @(Get-ChildItem -LiteralPath $tplDest -Filter "*.md" -File -Force).Count

    # ==============================================================================
    # PHASE 2: DEPLOY ALL 8 VERIFIED MANAGED RUNTIME FILES ATOMICALLY
    # ==============================================================================
    foreach ($relRt in $managedRuntimeFiles) {
        $s = Join-Path $FlowRoot $relRt
        $d = Join-Path $TargetRepo $relRt
        if ($runtimeAlreadyMatched.ContainsKey($relRt) -and (-not $ForceOverwriteRuntime)) {
            continue
        }
        $canOverwrite = ($ForceOverwriteRuntime -or (-not (Test-Path -LiteralPath $d)))
        Copy-AtomicFile -RootGuard $TargetRepo -Source $s -Destination $d -AllowOverwrite $canOverwrite -ExcludedRoots $ExcludedExecRoots
    }

    $guardCfgDst = Join-Path $TargetRepo ".smard-guardrails.json"
    if (-not (Test-HealthyExistingFile $guardCfgDst)) {
        $starterGuardCfg = @{
            schema_version = "0.7.0"
            base_branch = "main"
            micro_pr = @{
                max_reviewable_files = 20
                max_changed_lines = 800
                generated_mirror_prefixes = @()
                audited_generated_files = @()
                legacy_transition_branches = @{}
            }
            protected_paths = @(
                "docs/decisions/ADR-",
                "REFERENCES/",
                "INTENT.md",
                "NEWS.md",
                "REPOSITORY-CONSTITUTION.md",
                "upstream_manifest.json"
            )
            append_only_ledgers = @(
                @{ path = "INTENT.md"; row_id_pattern = "\bINTENT-\d{3,4}\b" },
                @{ path = "BUG-TRIAGE-LEDGER.md"; row_id_pattern = "\bEV-\d{3,4}\b" }
            )
            allowed_third_party_txt = @()
            self_contained_exempt_files = @()
            reviewer_gate = @{
                provider = "operator-local-env"
                model = ""
                effort = "max"
                block_severities = @("P0", "P1", "P2")
            }
        } | ConvertTo-Json -Depth 6
        Write-AtomicContent -RootGuard $TargetRepo -Destination $guardCfgDst -Content ($starterGuardCfg + "`n") -ExcludedRoots $ExcludedExecRoots
    }

    # ==============================================================================
    # PHASE 3: STARTER DOCUMENTS & CONSTITUTION POINTER
    # ==============================================================================
    foreach ($item in $starterFiles) {
        $s = Join-Path $FlowRoot $item.Src
        $d = Join-Path $TargetRepo $item.Dst
        if (-not (Test-HealthyExistingFile $d)) {
            if ($item.RawCopy) {
                Copy-AtomicFile -RootGuard $TargetRepo -Source $s -Destination $d -ExcludedRoots $ExcludedExecRoots
            } elseif ($item.ProjectSlugSub) {
                $raw = [System.IO.File]::ReadAllText($s, [System.Text.Encoding]::UTF8)
                $adapted = $raw.Replace('{{PROJECT_SLUG}}', $ProjectSlug)
                Write-AtomicContent -RootGuard $TargetRepo -Destination $d -Content $adapted -ExcludedRoots $ExcludedExecRoots
            } else {
                $raw = [System.IO.File]::ReadAllText($s, [System.Text.Encoding]::UTF8)
                $adapted = Convert-StarterLinks -Content $raw -RelativePrefixToTemplates $item.RelTpl
                # $item.Dst is relative to $TargetRepo (e.g. "INTENT.md" depth 0 -> "assets/", "docs/decisions/INDEX.md" depth 2 -> "../../assets/")
                $dstRelNorm = ($item.Dst -replace '\\', '/').Trim('/')
                $dstParentDepth = if ($dstRelNorm.Contains('/')) { $dstRelNorm.Split('/').Length - 1 } else { 0 }
                $relToRoot = "../" * $dstParentDepth
                $adapted = $adapted.Replace("](../../assets/", "](${relToRoot}assets/")
                if ($item.StripExampleRows) {
                    $adapted = [regex]::Replace($adapted, '(?m)^\| `EV-0001`.*$\r?\n?', '')
                    $adapted = [regex]::Replace($adapted, '(?m)^- `ORACLE-001`.*$\r?\n?', '')
                }
                Write-AtomicContent -RootGuard $TargetRepo -Destination $d -Content $adapted -ExcludedRoots $ExcludedExecRoots
            }
        }
    }

    $constDst = Join-Path $TargetRepo ".specify\memory\constitution.md"
    if (-not (Test-HealthyExistingFile $constDst)) {
        $constContent = @"
---
doc_id: "CONST-PTR"
project: "$ProjectSlug"
version: "0.7.0"
state: "draft"
---
# Spec-Kit Memory Constitution Pointer — $ProjectSlug

1. Follow ``INTENT.md`` (append-only) -> ``REPOSITORY-CONSTITUTION.md`` -> ``NEWS.md`` -> ``docs/decisions/INDEX.md`` -> ``upstream_manifest.json``.
2. Run ``python spec_governor/resolve.py --path <target>`` before editing adapters or workflows.
3. Enforce immutable ``.git/smard-hooks`` (``check_guardrails.py`` + optional local ``dual_reviewer.py`` + ``gitleaks``) before every commit and PR push.
"@
        Write-AtomicContent -RootGuard $TargetRepo -Destination $constDst -Content ($constContent + "`n") -ExcludedRoots $ExcludedExecRoots
    }

    foreach ($relRt in $managedRuntimeFiles) {
        $srcRt = Join-Path $FlowRoot $relRt
        $dstRt = Join-Path $TargetRepo $relRt
        if (-not (Test-HealthyExistingFile $dstRt)) {
            throw "FAIL-CLOSED: runtime file '$dstRt' missing after deployment."
        }
        if ((Get-NormalizedUtf8FileSha256Hex $srcRt) -ne (Get-NormalizedUtf8FileSha256Hex $dstRt)) {
            throw "FAIL-CLOSED: SHA-256 verification mismatch on '$dstRt'."
        }
    }
} else {
    $TargetRepo = (Resolve-PsFullPath -InputPath (Resolve-Path -LiteralPath $TargetRepoFull).Path).TrimEnd('\', '/')
    $tplCount = @(Get-ChildItem -LiteralPath $TplSrc -Filter "*.md" -File -Force).Count
}

# ==============================================================================
# PHASE 4: PROVISION IMMUTABLE `<worktreeGitDir>/smard-hooks/{bin,runtime,legacy}` & BIND `core.hooksPath`
# ==============================================================================
$stagesToWrap = [System.Collections.Generic.HashSet[string]]::new()
[void]$stagesToWrap.Add("pre-commit")
[void]$stagesToWrap.Add("pre-push")
$chainedPreviousHooksDir = ""
$hookConfigured = $false
$activeHooksDir = ""

function Resolve-MigratedHookSource {
    param([string]$HookCandidate)
    if (-not (Test-Path -LiteralPath $HookCandidate) -and (-not (Test-IsReparsePoint -LiteralPath $HookCandidate))) {
        return ""
    }
    if (Test-IsReparsePoint -LiteralPath $HookCandidate) {
        $fi = [System.IO.FileInfo]::new($HookCandidate)
        $resolvedTarget = $fi.ResolveLinkTarget($true)
        if ($null -eq $resolvedTarget -or (-not (Test-Path -LiteralPath $resolvedTarget.FullName -PathType Leaf)) -or (Test-IsReparsePoint -LiteralPath $resolvedTarget.FullName)) {
            throw "SECURITY FAIL-CLOSED: active hook '$HookCandidate' is a dangling or non-regular symlink; resolve it before rebinding core.hooksPath."
        }
        Assert-NoReparseAncestors -CandidatePath $resolvedTarget.FullName
        $inTarget = Test-IsContainedUnder -RootPath $TargetRepo -CandidatePath $resolvedTarget.FullName
        $inCommon = Test-IsContainedUnder -RootPath $commonDir -CandidatePath $resolvedTarget.FullName
        $inWtGit = Test-IsContainedUnder -RootPath $worktreeGitDir -CandidatePath $resolvedTarget.FullName
        if (-not ($inTarget -or $inCommon -or $inWtGit)) {
            throw "SECURITY FAIL-CLOSED: symlinked hook '$HookCandidate' points outside repository/git boundary ('$($resolvedTarget.FullName)')."
        }
        if (-not (Test-PosixExecutableHook -LiteralPath $resolvedTarget.FullName)) {
            return ""
        }
        return $resolvedTarget.FullName
    }
    if (-not (Test-PosixExecutableHook -LiteralPath $HookCandidate)) {
        return ""
    }
    return $HookCandidate
}

if ($InitGitHook -and $isGitRepo) {
    $smardHooksRoot = Join-Path $worktreeGitDir "smard-hooks"
    $smardHooksBin = Join-Path $smardHooksRoot "bin"
    $smardHooksRuntime = Join-Path $smardHooksRoot "runtime"
    $smardHooksLegacy = Join-Path $smardHooksRoot "legacy"
    foreach ($vaultDir in @($smardHooksRoot, $smardHooksBin, $smardHooksRuntime, $smardHooksLegacy)) {
        Assert-SafeContainedPath -RootPath $worktreeGitDir -CandidatePath $vaultDir
        if (-not (Test-Path -LiteralPath $vaultDir)) {
            New-Item -ItemType Directory -Path $vaultDir -Force | Out-Null
        }
        Assert-SafeContainedPath -RootPath $worktreeGitDir -CandidatePath $vaultDir
    }

    foreach ($rtEntry in $hookRuntimeRelFiles) {
        $srcPy = Join-Path $FlowRoot $rtEntry.Rel
        $dstPy = Join-Path $smardHooksRuntime $rtEntry.Leaf
        Copy-AtomicFile -RootGuard $worktreeGitDir -Source $srcPy -Destination $dstPy -AllowOverwrite $true -ExcludedRoots $ExcludedExecRoots
        if ((Get-NormalizedUtf8FileSha256Hex $srcPy) -ne (Get-NormalizedUtf8FileSha256Hex $dstPy)) {
            throw "FAIL-CLOSED: SHA-256 verification mismatch on immutable git hook runtime '$dstPy'."
        }
    }

    $chainManifestPath = Join-Path $smardHooksRoot "chained-hooks.json"
    if ($prevHooksPath -and $resolvedPrevHooksDir -and (-not $alreadyBoundSmardHooks)) {
        $chainedPreviousHooksDir = $prevHooksPath
        $chainJson = @{
            previous_hooks_dir  = $prevHooksPath
            migrated_at_version = "0.7.0"
        } | ConvertTo-Json
        Write-AtomicContent -RootGuard $worktreeGitDir -Destination $chainManifestPath -Content ($chainJson + "`n") -AllowOverwrite $true -ExcludedRoots $ExcludedExecRoots

        if (Test-Path -LiteralPath $resolvedPrevHooksDir -PathType Container) {
            Assert-NoReparseAncestors -CandidatePath $resolvedPrevHooksDir
            foreach ($stName in $AllGitHookStages) {
                $srcHook = Resolve-MigratedHookSource -HookCandidate (Join-Path $resolvedPrevHooksDir $stName)
                if ($srcHook) {
                    if (Test-HasSmardManagedHookMarker -LiteralPath $srcHook) {
                        continue
                    }
                    $expectedWrap = Get-CanonicalManagedHookContent -HookTemplateText $baseHookTemplateText -Stage $stName
                    $srcHookHash = TryGet-NormalizedUtf8FileSha256Hex $srcHook
                    if (($null -eq $srcHookHash) -or ((Get-Utf8Sha256Hex $expectedWrap) -ne $srcHookHash)) {
                        $legacySnap = Join-Path $smardHooksLegacy "previous-hooks-$stName.legacy"
                        Copy-AtomicFile -RootGuard $worktreeGitDir -Source $srcHook -Destination $legacySnap -Executable -ExcludedRoots $ExcludedExecRoots
                        [void]$stagesToWrap.Add($stName)
                    }
                }
            }
        }
    } elseif ((-not $alreadyBoundSmardHooks) -and (-not $prevHooksPath)) {
        $defaultGitHooksDir = Join-Path $commonDir "hooks"
        if (Test-Path -LiteralPath $defaultGitHooksDir -PathType Container) {
            Assert-SafeContainedPath -RootPath $commonDir -CandidatePath $defaultGitHooksDir
            foreach ($stName in $AllGitHookStages) {
                $srcGitHook = Resolve-MigratedHookSource -HookCandidate (Join-Path $defaultGitHooksDir $stName)
                if ($srcGitHook) {
                    if (Test-HasSmardManagedHookMarker -LiteralPath $srcGitHook) {
                        continue
                    }
                    $expectedWrap = Get-CanonicalManagedHookContent -HookTemplateText $baseHookTemplateText -Stage $stName
                    $srcGitHookHash = TryGet-NormalizedUtf8FileSha256Hex $srcGitHook
                    if (($null -eq $srcGitHookHash) -or ((Get-Utf8Sha256Hex $expectedWrap) -ne $srcGitHookHash)) {
                        $gitSnap = Join-Path $smardHooksLegacy "git-hooks-$stName.legacy"
                        Copy-AtomicFile -RootGuard $worktreeGitDir -Source $srcGitHook -Destination $gitSnap -Executable -ExcludedRoots $ExcludedExecRoots
                        [void]$stagesToWrap.Add($stName)
                    }
                }
            }
        }
    }

    if ((-not $alreadyBoundSmardHooks) -and (-not [string]::IsNullOrWhiteSpace($inheritedLegacyVaultDir)) -and (Test-Path -LiteralPath $inheritedLegacyVaultDir -PathType Container)) {
        Assert-SafeContainedPath -RootPath $commonDir -CandidatePath $inheritedLegacyVaultDir
        foreach ($stName in $AllGitHookStages) {
            foreach ($legacyPrefix in @("previous-hooks-", "git-hooks-")) {
                $sibLegacyFile = Join-Path $inheritedLegacyVaultDir "$legacyPrefix$stName.legacy"
                $dstLegacyFile = Join-Path $smardHooksLegacy "$legacyPrefix$stName.legacy"
                if ((Test-Path -LiteralPath $dstLegacyFile) -or (-not (Test-PosixExecutableHook -LiteralPath $sibLegacyFile))) {
                    continue
                }
                if (Test-HasSmardManagedHookMarker -LiteralPath $sibLegacyFile) {
                    continue
                }
                Copy-AtomicFile -RootGuard $worktreeGitDir -Source $sibLegacyFile -Destination $dstLegacyFile -Executable -ExcludedRoots $ExcludedExecRoots
                [void]$stagesToWrap.Add($stName)
            }
        }
    }

    if ((Test-HealthyExistingFile $chainManifestPath) -and (-not $chainedPreviousHooksDir)) {
        $existingChain = [System.IO.File]::ReadAllText($chainManifestPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
        if ($existingChain.previous_hooks_dir) {
            $chainedPreviousHooksDir = [string]$existingChain.previous_hooks_dir
        }
    }

    foreach ($stName in $AllGitHookStages) {
        foreach ($legacyPrefix in @("previous-hooks-", "git-hooks-")) {
            if (Test-PosixExecutableHook -LiteralPath (Join-Path $smardHooksLegacy "$legacyPrefix$stName.legacy")) {
                [void]$stagesToWrap.Add($stName)
            }
        }
    }

    if (-not $HooksOnly) {
        foreach ($stName in ($stagesToWrap | Sort-Object)) {
            $existingWtHook = Join-Path $TargetRepo ".githooks\$stName"
            if (Test-HealthyExistingFile $existingWtHook) {
                $expectedWrap = Get-CanonicalManagedHookContent -HookTemplateText $baseHookTemplateText -Stage $stName
                $wtHookHash = TryGet-NormalizedUtf8FileSha256Hex $existingWtHook
                if (($null -eq $wtHookHash) -or ((Get-Utf8Sha256Hex $expectedWrap) -ne $wtHookHash)) {
                    $isManagedMarker = $false
                    try {
                        $curTxt = [System.IO.File]::ReadAllText($existingWtHook, [System.Text.UTF8Encoding]::new($false, $true))
                        $isManagedMarker = ($curTxt -match "SMARD_MANAGED_HOOK_V070")
                    } catch {
                        $isManagedMarker = $false
                    }
                    $bakName = if ($isManagedMarker) { "worktree-$worktreeSlug-$stName.customized.bak" } else { "worktree-$worktreeSlug-$stName.dormant.bak" }
                    Copy-AtomicFile -RootGuard $worktreeGitDir -Source $existingWtHook -Destination (Join-Path $smardHooksRoot $bakName) -ExcludedRoots $ExcludedExecRoots
                }
            }
        }
    }

    if ([string]::IsNullOrWhiteSpace($TrustedPythonRaw)) {
        $TrustedPythonRaw = Resolve-TrustedExternalBinary -Names $PyNames -ExcludedRoots $ExcludedExecRoots
        $TrustedPythonBin = $TrustedPythonRaw.Replace('\', '/')
        $ShebangPythonBin = Resolve-ShebangSafePythonPath -PythonPath $TrustedPythonRaw
    }
    $RuntimeEntryPy = (Join-Path $smardHooksRuntime "run_git_hook.py").Replace('\', '/')

    foreach ($stName in ($stagesToWrap | Sort-Object)) {
        if (-not [string]::IsNullOrEmpty($ShebangPythonBin)) {
            $binLauncher = @(
                "#!$ShebangPythonBin -I",
                "# SMARD_MANAGED_HOOK_V070",
                "import os, runpy, sys",
                "_ncwd = os.path.normcase(os.path.abspath(os.getcwd()))",
                "sys.path[:] = [p for p in sys.path if p and os.path.normcase(os.path.abspath(p)) != _ncwd]",
                "sys.argv = [$(ConvertTo-Json $RuntimeEntryPy -Compress), '--repo-root', os.path.abspath(os.getcwd()), $(ConvertTo-Json $stName -Compress), *sys.argv[1:]]",
                "runpy.run_path(sys.argv[0], run_name='__main__')"
            ) -join "`n"
        } else {
            $qPy = ConvertTo-PosixSingleQuoted -Value $TrustedPythonBin
            $qEntry = ConvertTo-PosixSingleQuoted -Value $RuntimeEntryPy
            $qStage = ConvertTo-PosixSingleQuoted -Value $stName
            $pyBootstrapInline = ConvertTo-PosixSingleQuoted -Value "import os, runpy, sys; _cwd = os.path.abspath(os.getcwd()); sys.argv = [sys.argv[1], '--repo-root', _cwd, sys.argv[2], *sys.argv[3:]]; runpy.run_path(sys.argv[0], run_name='__main__')"
            $binLauncher = @(
                "#!/bin/sh",
                "# SMARD_MANAGED_HOOK_V070",
                "exec $qPy -I -B -c $pyBootstrapInline $qEntry $qStage `"`$@`""
            ) -join "`n"
        }
        $binDst = Join-Path $smardHooksBin $stName
        Write-AtomicContent -RootGuard $worktreeGitDir -Destination $binDst -Content ($binLauncher + "`n") -Executable -AllowOverwrite $true -ExcludedRoots $ExcludedExecRoots
    }

    $activeHooksDir = $smardHooksBin
    $useWorktreeScope = ($hasSiblingWorktrees -or $worktreeConfigEnabled -or (-not $worktreeGitDir.Equals($commonDir, $cmp)))
    if ($useWorktreeScope) {
        $wtCfgFile = Join-Path $worktreeGitDir "config.worktree"
        if ((Test-Path -LiteralPath $wtCfgFile) -and (Test-IsReparsePoint -LiteralPath $wtCfgFile)) {
            throw "SECURITY BLOCKED: '$wtCfgFile' is a symlink or junction."
        }
        if (-not $worktreeConfigEnabled) {
            $extRes = Invoke-TrustedGit -GitBin $TrustedGitBin -TrustedPath $TrustedPath -WorkDir $TargetRepo -GitArgs @("config", "--local", "extensions.worktreeConfig", "true")
            if ($extRes.ExitCode -ne 0) {
                throw "FAIL-CLOSED: git config extensions.worktreeConfig failed ($($extRes.ExitCode)): $($extRes.StdErr.Trim())"
            }
        }
        if ((Test-Path -LiteralPath $wtCfgFile) -and (Test-IsReparsePoint -LiteralPath $wtCfgFile)) {
            throw "SECURITY BLOCKED: '$wtCfgFile' is a symlink or junction."
        }
        $cfgRes = Invoke-TrustedGit -GitBin $TrustedGitBin -TrustedPath $TrustedPath -WorkDir $TargetRepo -GitArgs @("config", "--worktree", "core.hooksPath", $smardHooksBin)
    } else {
        $cfgRes = Invoke-TrustedGit -GitBin $TrustedGitBin -TrustedPath $TrustedPath -WorkDir $TargetRepo -GitArgs @("config", "--local", "core.hooksPath", $smardHooksBin)
    }
    if ($cfgRes.ExitCode -ne 0) {
        throw "FAIL-CLOSED: configuring core.hooksPath '$smardHooksBin' failed ($($cfgRes.ExitCode)): $($cfgRes.StdErr.Trim())"
    }
    $hookConfigured = $true
}

if (-not $HooksOnly) {
    foreach ($stName in ($stagesToWrap | Sort-Object)) {
        $wrapperContent = Get-CanonicalManagedHookContent -HookTemplateText $baseHookTemplateText -Stage $stName
        $hookDst = Join-Path $TargetRepo ".githooks\$stName"
        $existsNow = Test-Path -LiteralPath $hookDst
        if ($existsNow -and (-not $InitGitHook) -and (-not $ForceOverwriteRuntime)) {
            continue
        }
        $matchesNow = $false
        if ($existsNow -and (Test-Path -LiteralPath $hookDst -PathType Leaf) -and (-not (Test-IsReparsePoint -LiteralPath $hookDst))) {
            $curHookDstHash = TryGet-NormalizedUtf8FileSha256Hex $hookDst
            $matchesNow = (($null -ne $curHookDstHash) -and ((Get-Utf8Sha256Hex $wrapperContent) -eq $curHookDstHash))
        }
        if ($matchesNow -and (-not $ForceOverwriteRuntime)) {
            continue
        }
        $allowHookWrite = ($ForceOverwriteRuntime -or (-not $existsNow))
        Write-AtomicContent -RootGuard $TargetRepo -Destination $hookDst -Content $wrapperContent -Executable -AllowOverwrite $allowHookWrite -ExcludedRoots $ExcludedExecRoots
    }
}

[ordered]@{
    status              = "BOOTSTRAPPED"
    target_repo         = $TargetRepo
    project_slug        = $ProjectSlug
    hooks_only          = [bool]$HooksOnly
    templates_v070      = $tplCount
    preserved_templates = $preservedTemplates
    chained_hooks_dir   = $chainedPreviousHooksDir
    wrapped_hook_stages = @($stagesToWrap | Sort-Object)
    hooks_path          = $activeHooksDir
    hooks_path_set      = $hookConfigured
    flow_version        = "0.7.0"
} | ConvertTo-Json -Depth 4
