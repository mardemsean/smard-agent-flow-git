#Requires -Version 7.2
<#
.SYNOPSIS
    Cerimônia Soberana de Assinatura e Contratação Humana — SMard Deterministic Protocol v1.0 (Endurecida v1.1)
.DESCRIPTION
    Implementa estritamente RULES.md (R3) e DOCUMENTARY-RATIFICATION.md com todas as blindagens adversariais (Adv12):
    1. Normaliza prefixos estendidos Win32 (\\?\) em $PSScriptRoot e $PSCommandPath (elimina FP-02).
    2. Verifica os 4 arquivos obrigatórios do lote — INCLUINDO o próprio $PSCommandPath (elimina FN-01 e FN-05).
    3. Remove todos os comentários HTML (<!-- ... -->) antes de analisar a tabela Markdown da Seção 1 (elimina FN-02a).
    4. Faz parsing estruturado linha a linha vinculando exatamente (RelPath, Sha256 de 64 hex, Encoding, Eol) com
       comparação hexadecimal OrdinalIgnoreCase (elimina FN-02c, FN-02d, FN-03 e FP-01) e exige digests distintos
       entre arquivos distintos (elimina FN-02b).
    5. Valida a máquina de estados entre o cabeçalho (**State:**) e a Seção 3 (**State of the response:**, ausência de
       placeholders [PENDING_OPERATOR_*] e hash SHA-256 real da manifestação humana), impedindo 'State: ratified' forjado (FN-04).
    6. No modo de assinatura (sem -VerifyOnly), bloqueia mecanicamente qualquer execução não-interativa, redirecionada
       ou sob pseudo-console de agente em background (código de saída 2: ERR_NON_INTERACTIVE_AGENT_BLOCKED).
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

$ProtocolDir = ConvertTo-CleanWinPath -RawPath $PSScriptRoot
$SelfPath    = ConvertTo-CleanWinPath -RawPath $PSCommandPath
$CharterPath = Join-Path $ProtocolDir 'SMARD-DETERMINISTIC-PROTOCOL-v1.0.md'
$RegoPath    = Join-Path $ProtocolDir 'policy\smard_pr_gate.rego'
$GatePath    = Join-Path $ProtocolDir 'smard_gatekeeper.py'
$ReceiptPath = Join-Path $ProtocolDir 'RATIFICATION-RECEIPT-PROTOCOL-v1.0.md'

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

foreach ($reqFile in @($CharterPath, $RegoPath, $GatePath, $SelfPath, $ReceiptPath)) {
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

# 1. Strip HTML comments (except leading audience marker) so hidden hashes in <!-- ... --> never count!
$strippedReceipt = [regex]::Replace($receiptText, '<!--[\s\S]*?-->', '')

# 2. Extract exact Section 1 Markdown table rows: | `rel` | ... | `64hex` | `ENC, EOL` | ... |
$rowPattern = '(?m)^\|\s*`(?<rel>[^`\r\n]+)`\s*\|[^|\r\n]+\|\s*`(?<sha>[0-9A-Fa-f]{64})`\s*\|\s*`(?<enc>UTF-8(?:-BOM)?),\s*(?<eol>LF|CRLF|NONE|MIXED)`\s*\|'
$rowMatches = [regex]::Matches($strippedReceipt, $rowPattern)
$parsedTable = @{}
foreach ($m in $rowMatches) {
    $relKey = $m.Groups['rel'].Value.Trim()
    if ($parsedTable.ContainsKey($relKey)) {
        [Console]::Error.WriteLine("ERR_DUPLICATE_RECEIPT_ROW: Entrada duplicada na tabela para '$relKey'.")
        exit 1
    }
    $parsedTable[$relKey] = [PSCustomObject]@{
        Sha256   = $m.Groups['sha'].Value.ToLowerInvariant()
        Encoding = $m.Groups['enc'].Value
        Eol      = $m.Groups['eol'].Value
    }
}

$targets = @(
    @{ Rel = 'protocol/SMARD-DETERMINISTIC-PROTOCOL-v1.0.md';  Full = $CharterPath },
    @{ Rel = 'protocol/policy/smard_pr_gate.rego';            Full = $RegoPath },
    @{ Rel = 'protocol/smard_gatekeeper.py';                  Full = $GatePath },
    @{ Rel = 'protocol/Sign-SmardDeterministicProtocol.ps1';  Full = $SelfPath }
)

$observedDigests = @{}
foreach ($t in $targets) {
    $rel = $t.Rel
    if (-not $parsedTable.ContainsKey($rel)) {
        [Console]::Error.WriteLine("ERR_MISSING_RECEIPT_ROW: Linha estruturada ausente na Secao 1 para '$rel'.")
        exit 1
    }
    $expected = $parsedTable[$rel]
    $actual = Get-ExactFileMetadata -FilePath $t.Full

    if (-not [string]::Equals($actual.Sha256, $expected.Sha256, [System.StringComparison]::OrdinalIgnoreCase)) {
        [Console]::Error.WriteLine(("ERR_RECEIPT_DIGEST_MISMATCH: {0} -> disk={1} vs receipt={2}" -f $rel, $actual.Sha256, $expected.Sha256))
        exit 1
    }
    if ($actual.Encoding -cne $expected.Encoding -or $actual.Eol -cne $expected.Eol) {
        [Console]::Error.WriteLine(("ERR_RECEIPT_ENCODING_EOL_MISMATCH: {0} -> disk=({1}, {2}) vs receipt=({3}, {4})" -f $rel, $actual.Encoding, $actual.Eol, $expected.Encoding, $expected.Eol))
        exit 1
    }
    if ($observedDigests.ContainsKey($actual.Sha256)) {
        [Console]::Error.WriteLine(("ERR_COLLIDING_TARGET_FILES: '{0}' compartilha bytes identicos com '{1}'!" -f $rel, $observedDigests[$actual.Sha256]))
        exit 1
    }
    $observedDigests[$actual.Sha256] = $rel
}

# 3. Validate State Machine Invariant between Header State and Section 3 (DOCUMENTARY-RATIFICATION.md:7, 58-60)
$stateMatch = [regex]::Match($strippedReceipt, '(?m)^\*\*State:\*\*\s*(?<st>[^\r\n]+)$')
if (-not $stateMatch.Success) {
    [Console]::Error.WriteLine("ERR_MALFORMED_RECEIPT_STATE: Campo '**State:**' ausente no recibo.")
    exit 1
}
$docState = $stateMatch.Groups['st'].Value.Trim()
$allowedStates = @('proposal', 'presented', 'awaiting response', 'ratified', 'rejected', 'paused', 'superseded')
if ($docState -notin $allowedStates) {
    [Console]::Error.WriteLine("ERR_INVALID_RECEIPT_STATE: Estado '$docState' invalido.")
    exit 1
}

$respMatch = [regex]::Match($strippedReceipt, '(?m)^\*\*State of the response:\*\*\s*(?<rst>[^\r\n]+)$')
if (-not $respMatch.Success) {
    [Console]::Error.WriteLine("ERR_MALFORMED_RECEIPT_SECTION3: Campo '**State of the response:**' ausente.")
    exit 1
}
$respState = $respMatch.Groups['rst'].Value.Trim()

if ($docState -ceq 'ratified') {
    if ($respState -cne 'received') {
        [Console]::Error.WriteLine("ERR_FORGED_RATIFIED_STATE: Recibo declara 'State: ratified' mas Secao 3 permanece '$respState'!")
        exit 1
    }
    if ($strippedReceipt -match '\[PENDING_OPERATOR_') {
        [Console]::Error.WriteLine("ERR_FORGED_RATIFIED_PLACEHOLDERS: Recibo declara 'State: ratified' mas contem placeholders pendentes!")
        exit 1
    }
    $bindMatch = [regex]::Match($strippedReceipt, '(?m)^\*\*Verifiable binding of the response \(private\):\*\*\s*`?(?<bh>[0-9A-Fa-f]{64})`?\s*$')
    if (-not $bindMatch.Success) {
        [Console]::Error.WriteLine("ERR_FORGED_RATIFIED_BINDING: Hash SHA-256 de 64 hex da resposta humana ausente na Secao 3!")
        exit 1
    }
} elseif ($docState -in @('proposal', 'presented', 'awaiting response')) {
    if ($respState -cne 'not yet received') {
        [Console]::Error.WriteLine("ERR_INCONSISTENT_PENDING_STATE: Estado '$docState' incompativel com resposta '$respState'.")
        exit 1
    }
}

if ($VerifyOnly) {
    Write-Host "OK_PROTOCOL_DIGESTS_VERIFIED: Todos os 4 alvos, codificacoes/EOL e invariantes da maquina de estados conferem exatamente com RATIFICATION-RECEIPT-PROTOCOL-v1.0.md."
    exit 0
}

# 4. BARREIRA MECÂNICA ANTI-AGENTE (RULES.md R3):
if ([Console]::IsInputRedirected -or [Console]::IsOutputRedirected -or (-not [Environment]::UserInteractive) -or ($env:SMARD_FORCE_NONINTERACTIVE_TEST -eq '1')) {
    [Console]::Error.WriteLine("ERR_NON_INTERACTIVE_AGENT_BLOCKED: A ratificacao e ato exclusivo do Operador Humano em console interativo. Agentes sao proibidos de assinar (RULES.md R3).")
    exit 2
}

Write-Host "==================================================================" -ForegroundColor Magenta
Write-Host " CERIMÔNIA DE CONTRATAÇÃO SOBERANA — SMARD DETERMINISTIC PROTOCOL " -ForegroundColor Yellow
Write-Host "==================================================================" -ForegroundColor Magenta
foreach ($t in $targets) {
    $m = Get-ExactFileMetadata -FilePath $t.Full
    Write-Host (" - {0} | SHA-256: {1} ({2}, {3})" -f $t.Rel, $m.Sha256, $m.Encoding, $m.Eol) -ForegroundColor Cyan
}
Write-Host ""
$decision = Read-Host "Digite exatamente 'RATIFICO PROTOCOLO SMARD-LULABY v1.0' para contratar (ou qualquer outro texto para cancelar)"
if ($decision -cne 'RATIFICO PROTOCOLO SMARD-LULABY v1.0') {
    Write-Host "Assinatura cancelada pelo operador. O recibo permanece em 'awaiting response'." -ForegroundColor Yellow
    exit 3
}

$reservations = Read-Host "Ressalvas opcionais do operador (pressione Enter se nenhuma)"
$ts = (Get-Date).ToString("yyyy-MM-ddTHH:mm:sszzz")
$bindingPayload = "$decision|$reservations|$ts"
$bindingHash = [System.BitConverter]::ToString(
    [System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($bindingPayload))
).Replace('-', '').ToLowerInvariant()

$updated = $receiptText.Replace("**State:** awaiting response", "**State:** ratified")
$updated = $updated.Replace("**State of the response:** not yet received", "**State of the response:** received")
$updated = $updated.Replace("[PENDING_OPERATOR_TIMESTAMP]", $ts)
$updated = $updated.Replace("[PENDING_OPERATOR_RESPONSE_SHA256]", ('`{0}`' -f $bindingHash))
$updated = $updated.Replace("[PENDING_OPERATOR_WORDS]", ("{0}{1}" -f $decision, $(if ($reservations) { " | Ressalvas: $reservations" } else { " | Sem ressalvas." })))

[System.IO.File]::WriteAllText($ReceiptPath, $updated, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "PROTOCOLO RATIFICADO COM SUCESSO EM $ts (Binding SHA-256: $bindingHash)." -ForegroundColor Green
exit 0
