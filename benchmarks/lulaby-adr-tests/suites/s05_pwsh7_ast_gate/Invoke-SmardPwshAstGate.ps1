<#
.SYNOPSIS
    Deterministic PowerShell 7 Native AST Gate for Lulaby ADR Verification (Suite s05).
.DESCRIPTION
    Uses [System.Management.Automation.Language.Parser]::ParseInput and optional local
    PSScriptAnalyzer to enforce three deterministic guarantees without external paths:
      1. Zero Parse Errors (UTF-8 BOM / CRLF / LF aware).
      2. Canonical AST Symbol SHA-256 Hashing & Lockfile Drift Protection across
         FunctionDefinitionAst nodes (invariant to comments, indentation, CRLF/LF, and UTF-8 BOM).
      3. Self-Contained Worktree + Anti-Desktop + Anti-Dynamic-Sink Security Gate.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string[]]$TargetPaths,

    [Parameter(Mandatory = $false)]
    [string]$WorktreeRoot = '',

    [Parameter(Mandatory = $false)]
    [string]$LockfilePath = '',

    [Parameter(Mandatory = $false)]
    [switch]$WriteLockfile,

    [Parameter(Mandatory = $false)]
    [switch]$VerifyLockfile,

    [Parameter(Mandatory = $false)]
    [switch]$SkipPSScriptAnalyzer,

    [Parameter(Mandatory = $false)]
    [switch]$JsonOutput
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$totalStopwatch = [System.Diagnostics.Stopwatch]::StartNew()
$parseElapsedMs = 0.0
$astWalkElapsedMs = 0.0
$pssaElapsedMs = 0.0

$scriptDir = $PSScriptRoot
$benchRoot = [System.IO.Path]::GetFullPath((Join-Path $scriptDir '..\..'))
if ([string]::IsNullOrWhiteSpace($WorktreeRoot)) {
    $resolvedWorktreeRoot = [System.IO.Path]::GetFullPath((Join-Path $benchRoot '..\..'))
} else {
    $resolvedWorktreeRoot = [System.IO.Path]::GetFullPath($WorktreeRoot)
}
$normalizedWorktreePrefix = $resolvedWorktreeRoot.TrimEnd('\', '/').Replace('/', '\')

# Attempt to load isolated PSScriptAnalyzer from .bench-tools/s05/psmodules if enabled
$pssaLoaded = $false
$pssaVersion = $null
if (-not $SkipPSScriptAnalyzer) {
    $localPssaDir = Join-Path $benchRoot '.bench-tools\s05\psmodules'
    if (Test-Path -LiteralPath $localPssaDir) {
        $psd1 = Get-ChildItem -LiteralPath $localPssaDir -Filter 'PSScriptAnalyzer.psd1' -Recurse -ErrorAction SilentlyContinue |
            Select-Object -First 1
        if ($null -ne $psd1) {
            Import-Module -Name $psd1.FullName -Force -ErrorAction Stop
            $modInfo = Get-Module -Name 'PSScriptAnalyzer'
            if ($null -ne $modInfo) {
                $pssaLoaded = $true
                $pssaVersion = $modInfo.Version.ToString()
            }
        }
    }
}

function ConvertTo-RelativeDisplayPath {
    param(
        [Parameter(Mandatory = $true)][string]$FullPath,
        [Parameter(Mandatory = $true)][string]$BaseDir
    )
    $fullNorm = [System.IO.Path]::GetFullPath($FullPath)
    $baseNorm = [System.IO.Path]::GetFullPath($BaseDir).TrimEnd('\', '/')
    if ($fullNorm.StartsWith($baseNorm + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)) {
        return $fullNorm.Substring($baseNorm.Length + 1).Replace('\', '/')
    }
    if ($fullNorm.Equals($baseNorm, [System.StringComparison]::OrdinalIgnoreCase)) {
        return '.'
    }
    return [System.IO.Path]::GetFileName($fullNorm)
}

function Read-SourceFileWithEncodingMetadata {
    param([Parameter(Mandatory = $true)][string]$FilePath)

    $bytes = [System.IO.File]::ReadAllBytes($FilePath)
    $hasUtf8Bom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
    $utf8Strict = [System.Text.UTF8Encoding]::new($false, $true)
    if ($hasUtf8Bom) {
        $text = $utf8Strict.GetString($bytes, 3, $bytes.Length - 3)
    } else {
        $text = $utf8Strict.GetString($bytes, 0, $bytes.Length)
    }

    $crlfCount = ([regex]::Matches($text, "`r`n")).Count
    $bareLfCount = ([regex]::Matches($text, "(?<!`r)`n")).Count
    if ($crlfCount -gt 0 -and $bareLfCount -eq 0) {
        $lineEndingStyle = 'CRLF'
    } elseif ($bareLfCount -gt 0 -and $crlfCount -eq 0) {
        $lineEndingStyle = 'LF'
    } elseif ($crlfCount -gt 0 -and $bareLfCount -gt 0) {
        $lineEndingStyle = 'MIXED'
    } else {
        $lineEndingStyle = 'SINGLE_LINE'
    }

    return [PSCustomObject]@{
        Text            = $text
        ByteLength      = $bytes.Length
        HasUtf8Bom      = $hasUtf8Bom
        LineEndingStyle = $lineEndingStyle
    }
}

function Get-ExpandableStringTemplate {
    param([Parameter(Mandatory = $true)][System.Management.Automation.Language.ExpandableStringExpressionAst]$Node)

    $rawSlice = $Node.Extent.Text
    $baseOffset = $Node.Extent.StartOffset
    $nested = @($Node.NestedExpressions | Sort-Object { $_.Extent.StartOffset })
    if ($nested.Count -eq 0) {
        return $Node.Value.Replace("`r`n", "`n")
    }

    $sb = [System.Text.StringBuilder]::new()
    $cursor = 0
    for ($idx = 0; $idx -lt $nested.Count; $idx++) {
        $expr = $nested[$idx]
        $relStart = $expr.Extent.StartOffset - $baseOffset
        $relEnd = $expr.Extent.EndOffset - $baseOffset
        if ($relStart -gt $cursor) {
            $null = $sb.Append($rawSlice.Substring($cursor, $relStart - $cursor))
        }
        $null = $sb.Append('${').Append($idx).Append('}')
        $cursor = $relEnd
    }
    if ($cursor -lt $rawSlice.Length) {
        $null = $sb.Append($rawSlice.Substring($cursor))
    }

    $template = $sb.ToString().Replace("`r`n", "`n")
    # Strip outer quote delimiters so template captures pure literal segments + placeholders
    if ($template.StartsWith('@"') -and $template.EndsWith('"@')) {
        if ($template.Length -ge 6) {
            $template = $template.Substring(3, $template.Length - 6)
        }
    } elseif ($template.StartsWith('"') -and $template.EndsWith('"') -and $template.Length -ge 2) {
        $template = $template.Substring(1, $template.Length - 2)
    }
    return $template
}

$script:AstPropertyCache = @{}

function ConvertTo-CanonicalAstRepresentation {
    param([Parameter(Mandatory = $false)]$Node)

    if ($null -eq $Node) {
        return 'null'
    }

    $nodeType = $Node.GetType()
    $typeKey = $nodeType.FullName
    $props = $script:AstPropertyCache[$typeKey]
    if ($null -eq $props) {
        $rawProps = $nodeType.GetProperties([System.Reflection.BindingFlags]'Public,Instance')
        $filtered = [System.Collections.Generic.List[System.Reflection.PropertyInfo]]::new()
        foreach ($rp in $rawProps) {
            if ($rp.Name -ne 'Extent' -and $rp.Name -ne 'Parent' -and $rp.Name -ne 'ErrorPosition') {
                $filtered.Add($rp)
            }
        }
        $props = @($filtered | Sort-Object Name)
        $script:AstPropertyCache[$typeKey] = $props
    }

    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.Append('(').Append($nodeType.Name)

    foreach ($prop in $props) {
        $propName = $prop.Name
        $propVal = $prop.GetValue($Node, $null)
        $null = $sb.Append('|').Append($propName).Append('=')

        if ($null -eq $propVal) {
            $null = $sb.Append('null')
            continue
        }

        # Special-case ExpandableStringExpressionAst.Value so whitespace/comments inside $() never leak
        if ($Node -is [System.Management.Automation.Language.ExpandableStringExpressionAst] -and $propName -eq 'Value') {
            $tpl = Get-ExpandableStringTemplate -Node $Node
            $tplBytes = [System.Text.Encoding]::UTF8.GetBytes($tpl)
            $null = $sb.Append('tpl:').Append([System.Convert]::ToBase64String($tplBytes))
            continue
        }

        if ($propVal -is [System.Management.Automation.Language.Ast]) {
            $null = $sb.Append((ConvertTo-CanonicalAstRepresentation -Node $propVal))
            continue
        }

        if ($propVal -is [System.Management.Automation.Language.ITypeName]) {
            $null = $sb.Append($propVal.FullName)
            continue
        }

        if ($propVal -is [System.Management.Automation.Language.Token]) {
            $null = $sb.Append($propVal.Kind.ToString())
            continue
        }

        if ($propVal -is [System.Management.Automation.VariablePath]) {
            $null = $sb.Append($propVal.UserPath)
            continue
        }

        if ($propVal -is [System.Type]) {
            $null = $sb.Append($propVal.FullName)
            continue
        }

        if ($propVal -is [string]) {
            $normalizedStr = $propVal.Replace("`r`n", "`n")
            $strBytes = [System.Text.Encoding]::UTF8.GetBytes($normalizedStr)
            $null = $sb.Append('s:').Append([System.Convert]::ToBase64String($strBytes))
            continue
        }

        if ($propVal -is [bool] -or $propVal -is [System.Enum]) {
            $null = $sb.Append($propVal.ToString())
            continue
        }

        if ($propVal -is [System.ValueType]) {
            $inv = [System.Convert]::ToString($propVal, [System.Globalization.CultureInfo]::InvariantCulture)
            $null = $sb.Append($propVal.GetType().FullName).Append(':').Append($inv)
            continue
        }

        if ($propVal -is [System.Collections.IEnumerable]) {
            $null = $sb.Append('[')
            $firstItem = $true
            foreach ($item in $propVal) {
                if (-not $firstItem) {
                    $null = $sb.Append(',')
                }
                $firstItem = $false
                if ($null -eq $item) {
                    $null = $sb.Append('null')
                } elseif ($item -is [System.Management.Automation.Language.Ast]) {
                    $null = $sb.Append((ConvertTo-CanonicalAstRepresentation -Node $item))
                } elseif ($item -is [System.Management.Automation.Language.ITypeName]) {
                    $null = $sb.Append($item.FullName)
                } elseif ($item.GetType().IsGenericType -and $item.GetType().Name.StartsWith('Tuple`')) {
                    $t1 = ConvertTo-CanonicalAstRepresentation -Node $item.Item1
                    $t2 = ConvertTo-CanonicalAstRepresentation -Node $item.Item2
                    $null = $sb.Append('<').Append($t1).Append(':').Append($t2).Append('>')
                } else {
                    $null = $sb.Append([System.Convert]::ToString($item, [System.Globalization.CultureInfo]::InvariantCulture))
                }
            }
            $null = $sb.Append(']')
            continue
        }

        $fallbackStr = [System.Convert]::ToString($propVal, [System.Globalization.CultureInfo]::InvariantCulture)
        $null = $sb.Append($fallbackStr)
    }

    $null = $sb.Append(')')
    return $sb.ToString()
}

function Get-Sha256Hex {
    param([Parameter(Mandatory = $true)][string]$Content)
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Content)
    $hashBytes = [System.Security.Cryptography.SHA256]::HashData($bytes)
    return ([System.BitConverter]::ToString($hashBytes)).Replace('-', '').ToLowerInvariant()
}

function Test-CandidatePathInsideWorktree {
    param(
        [Parameter(Mandatory = $true)][string]$CandidatePath,
        [Parameter(Mandatory = $true)][string]$WorktreePrefix
    )
    # Any dynamic PowerShell variable inside a drive-rooted path cannot be statically proven inside worktree
    if ($CandidatePath -match '\$[A-Za-z_{]') {
        return $false
    }
    try {
        $trimmed = $CandidatePath.Trim().TrimEnd(';', ',', ')', ']', '}', '"', "'")
        if ($trimmed -match '^[A-Za-z]:[\\/]?$') {
            $full = ($trimmed.Substring(0, 2) + '\')
        } else {
            $full = [System.IO.Path]::GetFullPath($trimmed).TrimEnd('\', '/').Replace('/', '\')
        }
        return (
            $full.Equals($WorktreePrefix, [System.StringComparison]::OrdinalIgnoreCase) -or
            $full.StartsWith($WorktreePrefix + '\', [System.StringComparison]::OrdinalIgnoreCase)
        )
    } catch {
        return $false
    }
}

function Invoke-SecurityAstAudit {
    param(
        [Parameter(Mandatory = $true)][System.Management.Automation.Language.ScriptBlockAst]$RootAst,
        [Parameter(Mandatory = $true)][string]$RelativeFile,
        [Parameter(Mandatory = $true)][string]$WorktreePrefix
    )

    $violations = [System.Collections.Generic.List[object]]::new()

    $winDriveRegex = [regex]::new('(?<![A-Za-z0-9_/.:-])([A-Za-z]:[\\/][^\s"''`<>|*?]*)')
    $uncRegex = [regex]::new('(?:^|[\s"''=])(\\\\[A-Za-z0-9._-]{1,253}\\[A-Za-z0-9$._-][^\s"''`<>|*?]*)')
    $posixExternalRegex = [regex]::new('(?<![A-Za-z0-9_.:?(-])(/(?:Users|home|mnt|opt|var|tmp|private)(?:/[^\s"''`<>|*?]*)?)')
    $homeVarPathRegex = [regex]::new('(?i)(?:^|[\s"''=])(\$\{?HOME\}?|\$\{?env:USERPROFILE\}?|\$\{?env:HOMEDRIVE\}?|\$\{?env:HOMEPATH\}?)[\\/]')
    $desktopPathRegex = [regex]::new('(?i)([\\/~]Desktop([\\/]|$)|^Desktop[\\/])')

    # 1. Inspect StringConstantExpressionAst & ExpandableStringExpressionAst
    $stringNodes = $RootAst.FindAll({
        param($n)
        ($n -is [System.Management.Automation.Language.StringConstantExpressionAst]) -or
        ($n -is [System.Management.Automation.Language.ExpandableStringExpressionAst])
    }, $true)

    foreach ($sNode in $stringNodes) {
        $val = $sNode.Value
        $line = $sNode.Extent.StartLineNumber

        if ($desktopPathRegex.IsMatch($val)) {
            $violations.Add([PSCustomObject]@{
                RuleId   = 'ANTI_DESKTOP_PATH'
                AstNode  = $sNode.GetType().Name
                File     = $RelativeFile
                Line     = $line
                Snippet  = $sNode.Extent.Text
                Message  = 'Desktop path target is strictly forbidden by Law 12.'
            })
        }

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

        if ($uncRegex.IsMatch($val)) {
            $violations.Add([PSCustomObject]@{
                RuleId   = 'EXTERNAL_UNC_PATH'
                AstNode  = $sNode.GetType().Name
                File     = $RelativeFile
                Line     = $line
                Snippet  = $sNode.Extent.Text
                Message  = 'External UNC network share path is forbidden in self-contained worktree.'
            })
        }

        if ($posixExternalRegex.IsMatch($val) -or $homeVarPathRegex.IsMatch($val)) {
            $violations.Add([PSCustomObject]@{
                RuleId   = 'EXTERNAL_HOST_PATH'
                AstNode  = $sNode.GetType().Name
                File     = $RelativeFile
                Line     = $line
                Snippet  = $sNode.Extent.Text
                Message  = 'Host user/home path outside the self-contained worktree is forbidden.'
            })
        }
    }

    # 2. Inspect MemberExpressionAst & InvokeMemberExpressionAst for SpecialFolder::Desktop, GetFolderPath('Desktop'), ScriptBlock::Create, InvokeScript
    $memberNodes = $RootAst.FindAll({
        param($n)
        $n -is [System.Management.Automation.Language.MemberExpressionAst]
    }, $true)

    foreach ($mNode in $memberNodes) {
        $memberName = $mNode.Member.Extent.Text.Trim('''', '"')
        $exprText = $mNode.Expression.Extent.Text
        $line = $mNode.Extent.StartLineNumber

        if ($exprText -match '(?i)SpecialFolder' -and $memberName -match '(?i)^Desktop(Directory)?$') {
            $violations.Add([PSCustomObject]@{
                RuleId   = 'ANTI_DESKTOP_SPECIALFOLDER'
                AstNode  = $mNode.GetType().Name
                File     = $RelativeFile
                Line     = $line
                Snippet  = $mNode.Extent.Text
                Message  = 'SpecialFolder::Desktop enumeration access is forbidden.'
            })
        }

        if ($mNode -is [System.Management.Automation.Language.InvokeMemberExpressionAst]) {
            if ($memberName -ieq 'GetFolderPath' -and $null -ne $mNode.Arguments) {
                foreach ($arg in $mNode.Arguments) {
                    if ($arg.Extent.Text -match '(?i)Desktop') {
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

            if (($exprText -match '(?i)ScriptBlock\]?$' -and $memberName -ieq 'Create') -or ($memberName -ieq 'InvokeScript')) {
                $violations.Add([PSCustomObject]@{
                    RuleId   = 'UNSAFE_DYNAMIC_SINK'
                    AstNode  = $mNode.GetType().Name
                    File     = $RelativeFile
                    Line     = $line
                    Snippet  = $mNode.Extent.Text
                    Message  = 'Dynamic ScriptBlock compilation/execution sink is forbidden.'
                })
            }
        }
    }

    # 3. Inspect CommandAst for Invoke-Expression / iex and path cmdlets targeting bare Desktop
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

        if (-not [string]::IsNullOrWhiteSpace($cmdName)) {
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

            if ($pathCmdlets -icontains $leafCmd) {
                for ($i = 1; $i -lt $cNode.CommandElements.Count; $i++) {
                    $elem = $cNode.CommandElements[$i]
                    if ($elem -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
                        if ($elem.Value -match '(?i)^Desktop(Directory)?$') {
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
    }

    return $violations
}

# Collect target files deterministically
$targetFiles = [System.Collections.Generic.List[string]]::new()
foreach ($tp in $TargetPaths) {
    if (-not (Test-Path -LiteralPath $tp)) {
        throw "Target path does not exist: $tp"
    }
    $item = Get-Item -LiteralPath $tp
    if ($item.PSIsContainer) {
        $found = Get-ChildItem -LiteralPath $item.FullName -Include '*.ps1', '*.psm1' -Recurse -File |
            Sort-Object FullName
        foreach ($f in $found) {
            $targetFiles.Add($f.FullName)
        }
    } else {
        $targetFiles.Add($item.FullName)
    }
}

$allViolations = [System.Collections.Generic.List[object]]::new()
$fileSummaries = [System.Collections.Generic.List[object]]::new()
$symbolTable = [ordered]@{}

foreach ($filePath in $targetFiles) {
    $relFile = ConvertTo-RelativeDisplayPath -FullPath $filePath -BaseDir $resolvedWorktreeRoot
    $sourceMeta = Read-SourceFileWithEncodingMetadata -FilePath $filePath

    $swParse = [System.Diagnostics.Stopwatch]::StartNew()
    $tokens = $null
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput(
        $sourceMeta.Text,
        [ref]$tokens,
        [ref]$parseErrors
    )
    $swParse.Stop()
    $parseElapsedMs += $swParse.Elapsed.TotalMilliseconds

    foreach ($pErr in $parseErrors) {
        $allViolations.Add([PSCustomObject]@{
            RuleId   = 'SYNTAX_PARSE_ERROR'
            AstNode  = 'ParseError'
            File     = $relFile
            Line     = $pErr.Extent.StartLineNumber
            Snippet  = $pErr.Extent.Text
            Message  = "$($pErr.ErrorId): $($pErr.Message)"
        })
    }

    $swWalk = [System.Diagnostics.Stopwatch]::StartNew()
    $fnDefs = @($ast.FindAll({
        param($n)
        $n -is [System.Management.Automation.Language.FunctionDefinitionAst]
    }, $true))

    $fileSymbols = [ordered]@{}
    foreach ($fn in $fnDefs) {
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
    }

    $secViolations = Invoke-SecurityAstAudit -RootAst $ast -RelativeFile $relFile -WorktreePrefix $normalizedWorktreePrefix
    foreach ($v in $secViolations) {
        $allViolations.Add($v)
    }
    $swWalk.Stop()
    $astWalkElapsedMs += $swWalk.Elapsed.TotalMilliseconds

    if ($pssaLoaded -and $parseErrors.Count -eq 0) {
        $swPssa = [System.Diagnostics.Stopwatch]::StartNew()
        $pssaResults = @(Invoke-ScriptAnalyzer -ScriptDefinition $sourceMeta.Text -IncludeRule @(
            'PSAvoidUsingInvokeExpression',
            'PSAvoidGlobalAliases',
            'PSAvoidUsingPlainTextForPassword',
            'PSAvoidUsingConvertToSecureStringWithPlainText'
        ))
        $swPssa.Stop()
        $pssaElapsedMs += $swPssa.Elapsed.TotalMilliseconds

        foreach ($diag in $pssaResults) {
            # Avoid duplicate violation when PSAvoidUsingInvokeExpression overlaps UNSAFE_DYNAMIC_SINK on same line
            $alreadyFlagged = $false
            if ($diag.RuleName -eq 'PSAvoidUsingInvokeExpression') {
                foreach ($existing in $allViolations) {
                    if ($existing.File -eq $relFile -and $existing.Line -eq $diag.Line -and $existing.RuleId -eq 'UNSAFE_DYNAMIC_SINK') {
                        $alreadyFlagged = $true
                        break
                    }
                }
            }
            if (-not $alreadyFlagged) {
                $allViolations.Add([PSCustomObject]@{
                    RuleId   = "PSSA_$($diag.RuleName)"
                    AstNode  = 'PSScriptAnalyzer'
                    File     = $relFile
                    Line     = $diag.Line
                    Snippet  = "$($diag.Extent)"
                    Message  = $diag.Message
                })
            }
        }
    }

    $fileSummaries.Add([PSCustomObject]@{
        file            = $relFile
        byteLength      = $sourceMeta.ByteLength
        hasUtf8Bom      = $sourceMeta.HasUtf8Bom
        lineEndingStyle = $sourceMeta.LineEndingStyle
        tokenCount      = $tokens.Count
        parseErrorCount = $parseErrors.Count
        functionCount   = $fnDefs.Count
        functions       = $fileSymbols
    })
}

# Lockfile generation or verification
if ($WriteLockfile) {
    if ([string]::IsNullOrWhiteSpace($LockfilePath)) {
        throw "LockfilePath is required when -WriteLockfile is specified."
    }
    if ($allViolations.Count -eq 0) {
        $lockPayload = [ordered]@{
            schemaVersion = 1
            engine        = "pwsh-$($PSVersionTable.PSVersion)"
            symbols       = [ordered]@{}
        }
        # Key by function name within single-file mode or file::function when multiple files exist
        foreach ($entryKey in $symbolTable.Keys) {
            $item = $symbolTable[$entryKey]
            $fnName = $item.function
            $lockPayload.symbols[$fnName] = [ordered]@{
                sha256    = $item.sha256
                nodeCount = $item.nodeCount
            }
        }
        $lockDir = [System.IO.Path]::GetDirectoryName([System.IO.Path]::GetFullPath($LockfilePath))
        if (-not [string]::IsNullOrWhiteSpace($lockDir) -and -not (Test-Path -LiteralPath $lockDir)) {
            $null = New-Item -ItemType Directory -Force -Path $lockDir
        }
        $lockJson = $lockPayload | ConvertTo-Json -Depth 8
        [System.IO.File]::WriteAllText($LockfilePath, $lockJson, [System.Text.UTF8Encoding]::new($false))
    }
}

if ($VerifyLockfile) {
    if ([string]::IsNullOrWhiteSpace($LockfilePath) -or -not (Test-Path -LiteralPath $LockfilePath)) {
        $allViolations.Add([PSCustomObject]@{
            RuleId   = 'LOCKFILE_MISSING'
            AstNode  = 'Lockfile'
            File     = $LockfilePath
            Line     = 0
            Snippet  = ''
            Message  = 'Expected AST symbol lockfile does not exist.'
        })
    } else {
        $expectedLock = Get-Content -LiteralPath $LockfilePath -Raw -Encoding utf8 | ConvertFrom-Json
        $expectedProps = @($expectedLock.symbols.PSObject.Properties)

        $actualByFn = @{}
        foreach ($entryKey in $symbolTable.Keys) {
            $item = $symbolTable[$entryKey]
            $actualByFn[$item.function] = $item
        }

        foreach ($ep in $expectedProps) {
            $expectedName = $ep.Name
            $expectedSha = $ep.Value.sha256
            if (-not $actualByFn.ContainsKey($expectedName)) {
                $allViolations.Add([PSCustomObject]@{
                    RuleId   = 'SYMBOL_MISSING'
                    AstNode  = 'FunctionDefinitionAst'
                    File     = 'lockfile'
                    Line     = 0
                    Snippet  = $expectedName
                    Message  = "Locked function '$expectedName' was removed or renamed."
                })
            } else {
                $actualSha = $actualByFn[$expectedName].sha256
                if ($actualSha -ne $expectedSha) {
                    $allViolations.Add([PSCustomObject]@{
                        RuleId   = 'SYMBOL_AST_DRIFT'
                        AstNode  = 'FunctionDefinitionAst'
                        File     = $actualByFn[$expectedName].file
                        Line     = 0
                        Snippet  = $expectedName
                        Message  = "Canonical AST SHA-256 drift for '$expectedName': expected $expectedSha, got $actualSha."
                    })
                }
            }
        }

        foreach ($actualName in $actualByFn.Keys) {
            $foundInLock = $false
            foreach ($ep in $expectedProps) {
                if ($ep.Name -eq $actualName) {
                    $foundInLock = $true
                    break
                }
            }
            if (-not $foundInLock) {
                $allViolations.Add([PSCustomObject]@{
                    RuleId   = 'SYMBOL_UNTRACKED'
                    AstNode  = 'FunctionDefinitionAst'
                    File     = $actualByFn[$actualName].file
                    Line     = 0
                    Snippet  = $actualName
                    Message  = "Untracked function '$actualName' is absent from the AST lockfile."
                })
            }
        }
    }
}

$totalStopwatch.Stop()
$exitCode = if ($allViolations.Count -eq 0) { 0 } else { 1 }

$reportObj = [ordered]@{
    exitCode               = $exitCode
    passed                 = ($exitCode -eq 0)
    pwshVersion            = $PSVersionTable.PSVersion.ToString()
    psScriptAnalyzerLoaded = $pssaLoaded
    psScriptAnalyzerVer    = $pssaVersion
    totalElapsedMs         = [math]::Round($totalStopwatch.Elapsed.TotalMilliseconds, 3)
    parseElapsedMs         = [math]::Round($parseElapsedMs, 3)
    astWalkElapsedMs       = [math]::Round($astWalkElapsedMs, 3)
    pssaElapsedMs          = [math]::Round($pssaElapsedMs, 3)
    fileCount              = $fileSummaries.Count
    violationCount         = $allViolations.Count
    files                  = $fileSummaries
    symbols                = $symbolTable
    violations             = $allViolations
}

if ($JsonOutput) {
    Write-Output ($reportObj | ConvertTo-Json -Depth 10)
} else {
    if ($exitCode -eq 0) {
        Write-Output "[PASS] SmardPwshAstGate verified $($fileSummaries.Count) file(s) in $($reportObj.totalElapsedMs) ms (parse=$($reportObj.parseElapsedMs) ms, walk=$($reportObj.astWalkElapsedMs) ms)."
    } else {
        Write-Output "[FAIL] SmardPwshAstGate blocked $($allViolations.Count) violation(s) across $($fileSummaries.Count) file(s):"
        foreach ($v in $allViolations) {
            Write-Output "  - [$($v.RuleId)] $($v.File):$($v.Line) -> $($v.Message)"
        }
    }
}

exit $exitCode
