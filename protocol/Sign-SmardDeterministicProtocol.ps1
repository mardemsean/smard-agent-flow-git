#Requires -Version 7.2
<#
.SYNOPSIS
    Sovereign Human Ratification Receipt & TCB Manifest Verifier — SMard Deterministic Protocol v1.0
.DESCRIPTION
    Hardened v1.3 verifier preserving RULES.md (R3) and DOCUMENTARY-RATIFICATION.md:
    1. Normalizes Win32 extended prefixes (\\?\) on $PSScriptRoot and $PSCommandPath.
    2. Verifies exact bytes, SHA-256 digests, encodings, and EOLs of all governed protocol files
       declared in Section 1 of RATIFICATION-RECEIPT-PROTOCOL-v1.0.md AND cross-verifies
       protocol/release-manifest.json when present.
    3. Strips HTML comments before parsing Section 1 Markdown rows and enforces distinct digests.
    4. Enforces strict Ordinal state-machine invariants between '**State:**' and '**State of the response:**'
       and blocks any invisible Unicode format characters (\p{Cf}).
    5. Without -VerifyOnly, mechanically blocks any non-interactive/agent execution (exit 2).
       Note: Cryptographic independent control requires detached OpenSSH Ed25519 signature over
       protocol/release-manifest.json verified by protocol/verify_attestation.py.
#>
[CmdletBinding()]
param(
    [switch]$VerifyOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function ConvertTo-CleanWinPath {
    param([Parameter(Mandatory)][string]$RawPath)
    if ($RawPath.StartsWith('\\?\UNC\', [System.StringComparison]::OrdinalIgnoreCase)) {
        return '\\' + $RawPath.Substring(8)
    }
    if ($RawPath.StartsWith('\\?\', [System.StringComparison]::OrdinalIgnoreCase)) {
        return $RawPath.Substring(4)
    }
    return $RawPath
}

$ProtocolDir  = ConvertTo-CleanWinPath -RawPath $PSScriptRoot
$RepoRoot     = Split-Path -Parent $ProtocolDir
$SelfPath     = ConvertTo-CleanWinPath -RawPath $PSCommandPath
$CharterPath  = Join-Path $ProtocolDir 'SMARD-DETERMINISTIC-PROTOCOL-v1.0.md'
$RegoPath     = Join-Path $ProtocolDir 'policy\smard_pr_gate.rego'
$GatePath     = Join-Path $ProtocolDir 'smard_gatekeeper.py'
$ReceiptPath  = Join-Path $ProtocolDir 'RATIFICATION-RECEIPT-PROTOCOL-v1.0.md'
$ManifestPath = Join-Path $ProtocolDir 'release-manifest.json'

function Get-ExactFileMetadata {
    param([Parameter(Mandatory)][string]$FilePath)
    $cleanPath = ConvertTo-CleanWinPath -RawPath $FilePath
    $bytes = [System.IO.File]::ReadAllBytes($cleanPath)
    $sha   = [System.BitConverter]::ToString(
        [System.Security.Cryptography.SHA256]::HashData($bytes)
    ).Replace('-', '').ToLowerInvariant()

    $hasBom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
    $crlf = 0
    $lfOnly = 0
    for ($i = 0; $i -lt $bytes.Length; $i++) {
        if ($bytes[$i] -eq 0x0A) {
            if ($i -gt 0 -and $bytes[$i - 1] -eq 0x0D) { $crlf++ } else { $lfOnly++ }
        }
    }
    $eol = if ($crlf -gt 0 -and $lfOnly -eq 0) { 'CRLF' }
           elseif ($lfOnly -gt 0 -and $crlf -eq 0) { 'LF' }
           elseif ($crlf -eq 0 -and $lfOnly -eq 0) { 'NONE' }
           else { 'MIXED' }

    return [PSCustomObject]@{
        Path     = $cleanPath
        Sha256   = $sha
        Bytes    = $bytes.Length
        Encoding = if ($hasBom) { 'UTF-8-BOM' } else { 'UTF-8' }
        Eol      = $eol
    }
}

foreach ($reqFile in @($CharterPath, $RegoPath, $GatePath, $SelfPath, $ReceiptPath, $ManifestPath)) {
    if (-not (Test-Path -LiteralPath $reqFile)) {
        [Console]::Error.WriteLine("ERR_MISSING_PROTOCOL_FILE: $reqFile")
        exit 1
    }
}

$rawReceiptBytes = [System.IO.File]::ReadAllBytes($ReceiptPath)
$receiptHasBom = ($rawReceiptBytes.Length -ge 3 -and $rawReceiptBytes[0] -eq 0xEF -and $rawReceiptBytes[1] -eq 0xBB -and $rawReceiptBytes[2] -eq 0xBF)
$receiptText = if ($receiptHasBom) {
    [System.Text.Encoding]::UTF8.GetString($rawReceiptBytes, 3, $rawReceiptBytes.Length - 3)
} else {
    [System.Text.Encoding]::UTF8.GetString($rawReceiptBytes)
}

$strippedReceipt = [regex]::Replace($receiptText, '<!--[\s\S]*?-->', '')
$rowPattern = '(?m)^\|\s*`(?<rel>[^`\r\n]+)`\s*\|[^|\r\n]+\|\s*`(?<sha>[0-9A-Fa-f]{64})`\s*\|\s*`(?<enc>UTF-8(?:-BOM)?),\s*(?<eol>LF|CRLF|NONE|MIXED)`\s*\|'
$rowMatches = [regex]::Matches($strippedReceipt, $rowPattern)
$parsedTable = [ordered]@{}
foreach ($m in $rowMatches) {
    $relKey = $m.Groups['rel'].Value.Trim()
    if ($parsedTable.Contains($relKey)) {
        [Console]::Error.WriteLine("ERR_DUPLICATE_RECEIPT_ROW: Duplicate row for '$relKey'.")
        exit 1
    }
    $parsedTable[$relKey] = [PSCustomObject]@{
        Sha256   = $m.Groups['sha'].Value.ToLowerInvariant()
        Encoding = $m.Groups['enc'].Value
        Eol      = $m.Groups['eol'].Value
    }
}

$mandatoryTargets = @(
    @{ Rel = 'protocol/SMARD-DETERMINISTIC-PROTOCOL-v1.0.md';  Full = $CharterPath },
    @{ Rel = 'protocol/policy/smard_pr_gate.rego';            Full = $RegoPath },
    @{ Rel = 'protocol/smard_gatekeeper.py';                  Full = $GatePath },
    @{ Rel = 'protocol/Sign-SmardDeterministicProtocol.ps1';  Full = $SelfPath },
    @{ Rel = 'protocol/release-manifest.json';                Full = $ManifestPath }
)

$allTargets = [System.Collections.ArrayList]::new()
$seenRel = @{}
foreach ($t in $mandatoryTargets) {
    [void]$allTargets.Add($t)
    $seenRel[$t.Rel] = $true
}

foreach ($relKey in $parsedTable.Keys) {
    if (-not $seenRel.ContainsKey($relKey)) {
        if ($relKey -notmatch '^(?:protocol/[A-Za-z0-9_./-]+|\.gitattributes|\.github/[A-Za-z0-9_./-]+|tests/[A-Za-z0-9_./-]+)$') {
            [Console]::Error.WriteLine("ERR_UNEXPECTED_RECEIPT_ROW: Path outside governed TCB zone: '$relKey'.")
            exit 1
        }
        $extraFull = Join-Path $RepoRoot ($relKey.Replace('/', '\'))
        if (-not (Test-Path -LiteralPath $extraFull)) {
            [Console]::Error.WriteLine("ERR_MISSING_PROTOCOL_FILE: $extraFull")
            exit 1
        }
        [void]$allTargets.Add(@{ Rel = $relKey; Full = $extraFull })
        $seenRel[$relKey] = $true
    }
}

$observedDigests = @{}
foreach ($t in $allTargets) {
    $rel = $t.Rel
    if (-not $parsedTable.Contains($rel)) {
        [Console]::Error.WriteLine("ERR_MISSING_RECEIPT_ROW: Missing structured Section 1 row for '$rel'.")
        exit 1
    }
    $expected = $parsedTable[$rel]
    $actual = Get-ExactFileMetadata -FilePath $t.Full

    if (-not [string]::Equals($actual.Sha256, $expected.Sha256, [System.StringComparison]::OrdinalIgnoreCase)) {
        [Console]::Error.WriteLine(("ERR_RECEIPT_DIGEST_MISMATCH: {0} -> disk={1} vs receipt={2}" -f $rel, $actual.Sha256, $expected.Sha256))
        exit 1
    }
    if (-not [string]::Equals($actual.Encoding, $expected.Encoding, [System.StringComparison]::Ordinal) -or
        -not [string]::Equals($actual.Eol, $expected.Eol, [System.StringComparison]::Ordinal)) {
        [Console]::Error.WriteLine(("ERR_RECEIPT_ENCODING_EOL_MISMATCH: {0} -> disk=({1}, {2}) vs receipt=({3}, {4})" -f $rel, $actual.Encoding, $actual.Eol, $expected.Encoding, $expected.Eol))
        exit 1
    }
    if ($observedDigests.ContainsKey($actual.Sha256)) {
        [Console]::Error.WriteLine(("ERR_COLLIDING_TARGET_FILES: '{0}' collides byte-for-byte with '{1}'!" -f $rel, $observedDigests[$actual.Sha256]))
        exit 1
    }
    $observedDigests[$actual.Sha256] = $rel
}

# Also verify every entry inside protocol/release-manifest.json against disk bytes!
$manifestObj = Get-Content -LiteralPath $ManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json -AsHashtable
$tcbFiles = $manifestObj['tcb_files']
if ($null -eq $tcbFiles -or $tcbFiles.Count -eq 0) {
    [Console]::Error.WriteLine("ERR_EMPTY_RELEASE_MANIFEST: protocol/release-manifest.json contains zero tcb_files.")
    exit 1
}
foreach ($mRel in $tcbFiles.Keys) {
    $mFull = Join-Path $RepoRoot ($mRel.Replace('/', '\'))
    if (-not (Test-Path -LiteralPath $mFull)) {
        [Console]::Error.WriteLine("ERR_MISSING_TCB_MANIFEST_FILE: $mRel")
        exit 1
    }
    $mActual = Get-ExactFileMetadata -FilePath $mFull
    $mExp = $tcbFiles[$mRel]
    if (-not [string]::Equals($mActual.Sha256, [string]$mExp['sha256'], [System.StringComparison]::OrdinalIgnoreCase) -or
        $mActual.Encoding -ne [string]$mExp['encoding'] -or
        $mActual.Eol -ne [string]$mExp['eol']) {
        [Console]::Error.WriteLine("ERR_TCB_MANIFEST_MISMATCH: $mRel diverges from protocol/release-manifest.json.")
        exit 1
    }
}

$stateMatch = [regex]::Match($strippedReceipt, '(?m)^\*\*State:\*\*\s*(?<st>[^\r\n]+)\r?$')
if (-not $stateMatch.Success) {
    [Console]::Error.WriteLine("ERR_MALFORMED_RECEIPT_STATE: Missing '**State:**' field.")
    exit 1
}
$docState = $stateMatch.Groups['st'].Value.Trim()
if ([regex]::IsMatch($docState, '\p{Cf}')) {
    [Console]::Error.WriteLine("ERR_INVALID_RECEIPT_STATE: Invisible Unicode format characters forbidden in '**State:**'.")
    exit 1
}
$allowedStates = @('proposal', 'presented', 'awaiting response', 'ratified', 'rejected', 'paused', 'superseded')
$stateAllowed = $false
foreach ($as in $allowedStates) {
    if ([string]::Equals($docState, $as, [System.StringComparison]::Ordinal)) { $stateAllowed = $true; break }
}
if (-not $stateAllowed) {
    [Console]::Error.WriteLine("ERR_INVALID_RECEIPT_STATE: Invalid state '$docState'.")
    exit 1
}

$respMatch = [regex]::Match($strippedReceipt, '(?m)^\*\*State of the response:\*\*\s*(?<rst>[^\r\n]+)\r?$')
if (-not $respMatch.Success) {
    [Console]::Error.WriteLine("ERR_MALFORMED_RECEIPT_SECTION3: Missing '**State of the response:**' field.")
    exit 1
}
$respState = $respMatch.Groups['rst'].Value.Trim()
if ([regex]::IsMatch($respState, '\p{Cf}')) {
    [Console]::Error.WriteLine("ERR_INCONSISTENT_PENDING_STATE: Invisible Unicode format characters forbidden.")
    exit 1
}

if ([string]::Equals($docState, 'ratified', [System.StringComparison]::Ordinal)) {
    if (-not [string]::Equals($respState, 'received', [System.StringComparison]::Ordinal)) {
        [Console]::Error.WriteLine("ERR_FORGED_RATIFIED_STATE: Receipt declares 'State: ratified' while Section 3 is '$respState'!")
        exit 1
    }
    if ($strippedReceipt -match '\[PENDING_OPERATOR_') {
        [Console]::Error.WriteLine("ERR_FORGED_RATIFIED_PLACEHOLDERS: Receipt declares 'State: ratified' with pending placeholders!")
        exit 1
    }
    $sigPath = Join-Path $ProtocolDir 'release-manifest.json.sig'
    if (-not (Test-Path -LiteralPath $sigPath)) {
        [Console]::Error.WriteLine("ERR_MISSING_DETACHED_SIGNATURE: 'State: ratified' requires detached signature protocol/release-manifest.json.sig!")
        exit 1
    }
} elseif ([string]::Equals($docState, 'proposal', [System.StringComparison]::Ordinal) -or
          [string]::Equals($docState, 'presented', [System.StringComparison]::Ordinal) -or
          [string]::Equals($docState, 'awaiting response', [System.StringComparison]::Ordinal)) {
    if (-not [string]::Equals($respState, 'not yet received', [System.StringComparison]::Ordinal)) {
        [Console]::Error.WriteLine("ERR_INCONSISTENT_PENDING_STATE: State '$docState' incompatible with response '$respState'.")
        exit 1
    }
}

if ($VerifyOnly) {
    Write-Host ("OK_PROTOCOL_DIGESTS_VERIFIED: All {0} receipt targets and {1} TCB manifest entries verified cleanly (state='{2}')." -f $allTargets.Count, $tcbFiles.Count, $docState)
    exit 0
}

if ([Console]::IsInputRedirected -or [Console]::IsOutputRedirected -or (-not [Environment]::UserInteractive) -or ($env:SMARD_FORCE_NONINTERACTIVE_TEST -eq '1')) {
    [Console]::Error.WriteLine("ERR_NON_INTERACTIVE_AGENT_BLOCKED: Ratification is an exclusive human act requiring detached OpenSSH Ed25519 signature (RULES.md R3).")
    exit 2
}

Write-Host "Human ratification requires signing protocol/release-manifest.json with the Operator's sovereign OpenSSH Ed25519 key (ssh-keygen -Y sign -n smard-protocol-ratification-v1)." -ForegroundColor Yellow
exit 3
