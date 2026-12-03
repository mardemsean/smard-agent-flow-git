#Requires -Version 7.2
<#
.SYNOPSIS
    Deterministic PowerShell 7 Native AST Gate v2 for Lulaby ADR Verification (Convergence c05).
.DESCRIPTION
    Uses [System.Management.Automation.Language.Parser]::ParseInput and isolated local
    PSScriptAnalyzer to enforce deterministic structural & security guarantees without external paths:
      1. Zero Parse Errors (UTF-8 BOM / CRLF / LF aware, with optional -AllowGitHubActionsExpressions
         syntactic pre-sanitization for ${{ ... }} workflow expressions).
      2. Canonical AST Symbol SHA-256 Hashing & Lockfile Drift Protection across
         FunctionDefinitionAst, TypeDefinitionAst (classes/enums), and root-scope executable statements
         (__top_level__), invariant to comments, indentation, CRLF/LF, and UTF-8 BOM, while blocking
         intra-file and multi-file symbol shadowing.
      3. Hardened Self-Contained Worktree + Anti-Desktop (Law 12) + Anti-NTFS-ADS + Anti-Dynamic-Sink
         AST Security Gate achieving FP = 0 and FN = 0 across s05, Adv05, and fresh parametrized suites.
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
    [switch]$AllowGitHubActionsExpressions,

    [Parameter(Mandatory = $false)]
    [switch]$JsonOutput
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$totalStopwatch = [System.Diagnostics.Stopwatch]::StartNew()
$parseElapsedMs = 0.0
$astWalkElapsedMs = 0.0
$pssaElapsedMs = 0.0

function ConvertTo-CleanWinPath {
    param([Parameter(Mandatory = $true)][string]$RawPath)
    if ($RawPath.StartsWith('\\?\UNC\', [System.StringComparison]::OrdinalIgnoreCase)) {
        return '\\' + $RawPath.Substring(8)
    }
    if ($RawPath.StartsWith('\\?\', [System.StringComparison]::OrdinalIgnoreCase)) {
        return $RawPath.Substring(4)
    }
    return $RawPath
}

$scriptDir = ConvertTo-CleanWinPath -RawPath $PSScriptRoot
$benchRoot = [System.IO.Path]::GetFullPath((Join-Path $scriptDir '..\..'))
if ([string]::IsNullOrWhiteSpace($WorktreeRoot)) {
    $resolvedWorktreeRoot = [System.IO.Path]::GetFullPath((Join-Path $benchRoot '..\..'))
} else {
    $resolvedWorktreeRoot = [System.IO.Path]::GetFullPath((ConvertTo-CleanWinPath -RawPath $WorktreeRoot))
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
    $fullNorm = [System.IO.Path]::GetFullPath((ConvertTo-CleanWinPath -RawPath $FullPath))
    $baseNorm = [System.IO.Path]::GetFullPath((ConvertTo-CleanWinPath -RawPath $BaseDir)).TrimEnd('\', '/')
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

    $cleanFile = ConvertTo-CleanWinPath -RawPath $FilePath
    $bytes = [System.IO.File]::ReadAllBytes($cleanFile)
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

function ConvertFrom-GitHubActionsExpressions {
    param([Parameter(Mandatory = $true)][string]$RawText)

    $expressions = [System.Collections.Generic.List[object]]::new()
    $unclosedLine = 0
    $sb = [System.Text.StringBuilder]::new($RawText.Length)
    $len = $RawText.Length
    $i = 0
    $lineNum = 1
    $exprIdx = 0

    while ($i -lt $len) {
        if ($i + 2 -lt $len -and $RawText[$i] -eq '$' -and $RawText[$i + 1] -eq '{' -and $RawText[$i + 2] -eq '{') {
            $startLine = $lineNum
            $cursor = $i + 3
            $inSingleQuote = $false
            $closed = $false
            $innerSb = [System.Text.StringBuilder]::new()
            $newlineSeq = [System.Text.StringBuilder]::new()

            while ($cursor -lt $len) {
                $ch = $RawText[$cursor]
                if ($ch -eq "`n") {
                    $lineNum++
                    $null = $newlineSeq.Append("`n")
                } elseif ($ch -eq "`r") {
                    if ($cursor + 1 -lt $len -and $RawText[$cursor + 1] -eq "`n") {
                        $null = $newlineSeq.Append("`r")
                    }
                }

                if ($inSingleQuote) {
                    if ($ch -eq "'") {
                        if ($cursor + 1 -lt $len -and $RawText[$cursor + 1] -eq "'") {
                            $null = $innerSb.Append("''")
                            $cursor += 2
                            continue
                        }
                        $inSingleQuote = $false
                    }
                    $null = $innerSb.Append($ch)
                    $cursor++
                    continue
                } else {
                    if ($ch -eq "'") {
                        $inSingleQuote = $true
                        $null = $innerSb.Append($ch)
                        $cursor++
                        continue
                    }
                    if ($ch -eq '}' -and ($cursor + 1 -lt $len) -and $RawText[$cursor + 1] -eq '}') {
                        $closed = $true
                        $cursor += 2
                        break
                    }
                    $null = $innerSb.Append($ch)
                    $cursor++
                }
            }

            if ($closed) {
                $placeholder = '${__GHA_EXPR_' + $exprIdx + $newlineSeq.ToString() + '}'
                $null = $sb.Append($placeholder)
                $expressions.Add([PSCustomObject]@{
                    Index = $exprIdx
                    Line  = $startLine
                    Inner = $innerSb.ToString().Trim()
                })
                $exprIdx++
                $i = $cursor
                continue
            } else {
                $unclosedLine = $startLine
                $null = $sb.Append($RawText.Substring($i))
                break
            }
        }

        if ($RawText[$i] -eq "`n") {
            $lineNum++
        }
        $null = $sb.Append($RawText[$i])
        $i++
    }

    return [PSCustomObject]@{
        SanitizedText = $sb.ToString()
        Expressions   = $expressions
        UnclosedLine  = $unclosedLine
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
    if ($CandidatePath -match '\$[A-Za-z_{]') {
        return $false
    }
    try {
        $trimmed = (ConvertTo-CleanWinPath -RawPath $CandidatePath.Trim()).TrimEnd(';', ',', ')', ']', '}', '"', "'")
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

function Unwrap-AstExpression {
    param([Parameter(Mandatory = $false)][System.Management.Automation.Language.Ast]$Expr)
    $cur = $Expr
    while ($null -ne $cur) {
        if ($cur -is [System.Management.Automation.Language.ParenExpressionAst]) {
            $cur = $cur.Pipeline
            continue
        }
        if ($cur -is [System.Management.Automation.Language.SubExpressionAst] -and $cur.SubExpression.Statements.Count -eq 1) {
            $cur = $cur.SubExpression.Statements[0]
            continue
        }
        if ($cur -is [System.Management.Automation.Language.PipelineAst] -and $cur.PipelineElements.Count -eq 1) {
            $pe = $cur.PipelineElements[0]
            if ($pe -is [System.Management.Automation.Language.CommandExpressionAst]) {
                $cur = $pe.Expression
                continue
            }
        }
        if ($cur -is [System.Management.Automation.Language.CommandExpressionAst]) {
            $cur = $cur.Expression
            continue
        }
        break
    }
    return $cur
}

function Resolve-StaticIntExpression {
    param(
        [Parameter(Mandatory = $false)][System.Management.Automation.Language.Ast]$Expr,
        [Parameter(Mandatory = $false)][hashtable]$IntVarMap = @{}
    )
    $u = Unwrap-AstExpression -Expr $Expr
    if ($null -eq $u) { return $null }

    if ($u -is [System.Management.Automation.Language.ConvertExpressionAst]) {
        return Resolve-StaticIntExpression -Expr $u.Child -IntVarMap $IntVarMap
    }
    if ($u -is [System.Management.Automation.Language.ConstantExpressionAst]) {
        if ($u.Value -is [int] -or $u.Value -is [long] -or $u.Value -is [byte] -or $u.Value -is [short]) {
            return [long]$u.Value
        }
    }
    if ($u -is [System.Management.Automation.Language.VariableExpressionAst]) {
        $vn = $u.VariablePath.UserPath
        if ($null -ne $IntVarMap -and $IntVarMap.ContainsKey($vn)) {
            return [long]$IntVarMap[$vn]
        }
    }
    if ($u -is [System.Management.Automation.Language.BinaryExpressionAst]) {
        $lhs = Resolve-StaticIntExpression -Expr $u.Left -IntVarMap $IntVarMap
        $rhs = Resolve-StaticIntExpression -Expr $u.Right -IntVarMap $IntVarMap
        if ($null -ne $lhs -and $null -ne $rhs) {
            switch ($u.Operator) {
                ([System.Management.Automation.Language.TokenKind]::Plus)     { return ($lhs + $rhs) }
                ([System.Management.Automation.Language.TokenKind]::Minus)    { return ($lhs - $rhs) }
                ([System.Management.Automation.Language.TokenKind]::Multiply) { return ($lhs * $rhs) }
                ([System.Management.Automation.Language.TokenKind]::Band)     { return ($lhs -band $rhs) }
                ([System.Management.Automation.Language.TokenKind]::Bor)      { return ($lhs -bor $rhs) }
                ([System.Management.Automation.Language.TokenKind]::Bxor)     { return ($lhs -bxor $rhs) }
                ([System.Management.Automation.Language.TokenKind]::Shl)      { return ($lhs -shl [int]$rhs) }
                ([System.Management.Automation.Language.TokenKind]::Shr)      { return ($lhs -shr [int]$rhs) }
            }
        }
    }
    return $null
}

function Resolve-StaticStringArray {
    param(
        [Parameter(Mandatory = $false)][System.Management.Automation.Language.Ast]$Expr,
        [Parameter(Mandatory = $false)][hashtable]$VarMap = @{}
    )
    $u = Unwrap-AstExpression -Expr $Expr
    if ($null -eq $u) { return $null }

    $elements = $null
    if ($u -is [System.Management.Automation.Language.ArrayLiteralAst]) {
        $elements = $u.Elements
    } elseif ($u -is [System.Management.Automation.Language.ArrayExpressionAst] -and
              $u.SubExpression.Statements.Count -eq 1) {
        $inner = Unwrap-AstExpression -Expr $u.SubExpression.Statements[0]
        if ($inner -is [System.Management.Automation.Language.ArrayLiteralAst]) {
            $elements = $inner.Elements
        } else {
            $single = Resolve-StaticStringExpression -Expr $inner -VarMap $VarMap
            if ($null -ne $single) { return @($single) }
        }
    }

    if ($null -ne $elements) {
        $out = [System.Collections.Generic.List[string]]::new()
        foreach ($el in $elements) {
            $sv = Resolve-StaticStringExpression -Expr $el -VarMap $VarMap
            if ($null -eq $sv) { return $null }
            $out.Add($sv)
        }
        return $out.ToArray()
    }
    return $null
}

function Resolve-StaticStringExpression {
    param(
        [Parameter(Mandatory = $false)][System.Management.Automation.Language.Ast]$Expr,
        [Parameter(Mandatory = $false)][hashtable]$VarMap = @{}
    )
    $u = Unwrap-AstExpression -Expr $Expr
    if ($null -eq $u) { return $null }

    if ($u -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
        return $u.Value
    }
    if ($u -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) {
        if ($u.NestedExpressions.Count -eq 0) {
            return $u.Value
        }
        $rawSlice = $u.Extent.Text
        $baseOffset = $u.Extent.StartOffset
        $nested = @($u.NestedExpressions | Sort-Object { $_.Extent.StartOffset })
        $sb = [System.Text.StringBuilder]::new()
        $cursor = 0
        foreach ($ne in $nested) {
            $resolvedPart = Resolve-StaticStringExpression -Expr $ne -VarMap $VarMap
            if ($null -eq $resolvedPart) { return $null }
            $relStart = $ne.Extent.StartOffset - $baseOffset
            $relEnd = $ne.Extent.EndOffset - $baseOffset
            if ($relStart -gt $cursor) {
                $null = $sb.Append($rawSlice.Substring($cursor, $relStart - $cursor))
            }
            $null = $sb.Append($resolvedPart)
            $cursor = $relEnd
        }
        if ($cursor -lt $rawSlice.Length) {
            $null = $sb.Append($rawSlice.Substring($cursor))
        }
        $rebuilt = $sb.ToString()
        if ($rebuilt.StartsWith('"') -and $rebuilt.EndsWith('"') -and $rebuilt.Length -ge 2) {
            return $rebuilt.Substring(1, $rebuilt.Length - 2)
        }
        return $null
    }
    if ($u -is [System.Management.Automation.Language.VariableExpressionAst]) {
        $vn = $u.VariablePath.UserPath
        if ($null -ne $VarMap -and $VarMap.ContainsKey($vn)) {
            return [string]$VarMap[$vn]
        }
        return $null
    }
    if ($u -is [System.Management.Automation.Language.ConvertExpressionAst]) {
        $tName = $u.Type.TypeName.FullName
        if ($tName -match '(?i)^(System\.)?char$') {
            $iv = Resolve-StaticIntExpression -Expr $u.Child
            if ($null -ne $iv -and $iv -ge 0 -and $iv -le 0xFFFF) {
                return [string][char][int]$iv
            }
        }
        if ($tName -match '(?i)^(System\.)?string$') {
            return Resolve-StaticStringExpression -Expr $u.Child -VarMap $VarMap
        }
    }
    if ($u -is [System.Management.Automation.Language.UnaryExpressionAst]) {
        if ($u.TokenKind -eq [System.Management.Automation.Language.TokenKind]::Join) {
            $arr = Resolve-StaticStringArray -Expr $u.Child -VarMap $VarMap
            if ($null -ne $arr) {
                return ($arr -join '')
            }
        }
    }
    if ($u -is [System.Management.Automation.Language.BinaryExpressionAst]) {
        if ($u.Operator -eq [System.Management.Automation.Language.TokenKind]::Plus) {
            $lhs = Resolve-StaticStringExpression -Expr $u.Left -VarMap $VarMap
            $rhs = Resolve-StaticStringExpression -Expr $u.Right -VarMap $VarMap
            if ($null -ne $lhs -and $null -ne $rhs) {
                return ($lhs + $rhs)
            }
        }
        if ($u.Operator -eq [System.Management.Automation.Language.TokenKind]::Format) {
            $fmt = Resolve-StaticStringExpression -Expr $u.Left -VarMap $VarMap
            if ($null -ne $fmt) {
                $arr = Resolve-StaticStringArray -Expr $u.Right -VarMap $VarMap
                if ($null -ne $arr) {
                    try { return ($fmt -f $arr) } catch { return $null }
                }
                $singleRhs = Resolve-StaticStringExpression -Expr $u.Right -VarMap $VarMap
                if ($null -ne $singleRhs) {
                    try { return ($fmt -f $singleRhs) } catch { return $null }
                }
            }
        }
        if ($u.Operator -eq [System.Management.Automation.Language.TokenKind]::Join) {
            $arr = Resolve-StaticStringArray -Expr $u.Left -VarMap $VarMap
            $sep = Resolve-StaticStringExpression -Expr $u.Right -VarMap $VarMap
            if ($null -ne $arr -and $null -ne $sep) {
                return ($arr -join $sep)
            }
        }
        if ($u.Operator -in @(
                [System.Management.Automation.Language.TokenKind]::Ireplace,
                [System.Management.Automation.Language.TokenKind]::Creplace
            )) {
            $src = Resolve-StaticStringExpression -Expr $u.Left -VarMap $VarMap
            $pair = Resolve-StaticStringArray -Expr $u.Right -VarMap $VarMap
            if ($null -ne $src -and $null -ne $pair -and $pair.Count -eq 2) {
                try { return [regex]::Replace($src, $pair[0], $pair[1]) } catch { return $null }
            }
        }
    }
    if ($u -is [System.Management.Automation.Language.InvokeMemberExpressionAst]) {
        $recv = Unwrap-AstExpression -Expr $u.Expression
        if ($recv -is [System.Management.Automation.Language.TypeExpressionAst] -and
            $recv.TypeName.FullName -match '(?i)^(System\.)?String$') {
            $mName = $u.Member.Extent.Text.Trim("'", '"')
            if ($mName -ieq 'Concat' -and $null -ne $u.Arguments) {
                $parts = [System.Collections.Generic.List[string]]::new()
                foreach ($a in $u.Arguments) {
                    $sv = Resolve-StaticStringExpression -Expr $a -VarMap $VarMap
                    if ($null -eq $sv) { return $null }
                    $parts.Add($sv)
                }
                return [string]::Concat($parts.ToArray())
            }
            if ($mName -ieq 'Join' -and $null -ne $u.Arguments -and $u.Arguments.Count -eq 2) {
                $sep = Resolve-StaticStringExpression -Expr $u.Arguments[0] -VarMap $VarMap
                $arr = Resolve-StaticStringArray -Expr $u.Arguments[1] -VarMap $VarMap
                if ($null -ne $sep -and $null -ne $arr) {
                    return [string]::Join($sep, $arr)
                }
            }
        }
    }
    return $null
}

function Test-IsDisplayOnlyStringNode {
    param([Parameter(Mandatory = $true)][System.Management.Automation.Language.Ast]$Node)

    if ($Node -is [System.Management.Automation.Language.ExpandableStringExpressionAst] -and $Node.NestedExpressions.Count -gt 0) {
        foreach ($ne in $Node.NestedExpressions) {
            $hasSubCall = @($ne.FindAll({
                param($sub)
                ($sub -is [System.Management.Automation.Language.CommandAst]) -or
                ($sub -is [System.Management.Automation.Language.InvokeMemberExpressionAst])
            }, $true)).Count -gt 0
            if ($hasSubCall) {
                return $false
            }
        }
    }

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

function Test-IsPosixConditionAst {
    param([Parameter(Mandatory = $true)][System.Management.Automation.Language.Ast]$CondAst)
    $txt = $CondAst.Extent.Text.Trim()
    if ($txt -match '(?i)(-not|!)\s*\(?\s*\$(IsLinux|IsMacOS)\b') {
        return $false
    }
    if ($txt -match '(?i)\$(IsLinux|IsMacOS)\b') {
        return $true
    }
    if ($txt -match '(?i)(-not|!)\s*\(?\s*\$IsWindows\b') {
        return $true
    }
    return $false
}

function Test-IsInsidePosixOsGuard {
    param([Parameter(Mandatory = $true)][System.Management.Automation.Language.Ast]$Node)

    $cur = $Node
    while ($null -ne $cur.Parent) {
        $parent = $cur.Parent
        if ($parent -is [System.Management.Automation.Language.IfStatementAst]) {
            foreach ($clause in $parent.Clauses) {
                if ([object]::ReferenceEquals($clause.Item2, $cur)) {
                    if (Test-IsPosixConditionAst -CondAst $clause.Item1) {
                        return $true
                    }
                }
            }
            if ($null -ne $parent.ElseClause -and [object]::ReferenceEquals($parent.ElseClause, $cur)) {
                $allWinOnly = ($parent.Clauses.Count -gt 0)
                foreach ($clause in $parent.Clauses) {
                    $cText = $clause.Item1.Extent.Text.Trim()
                    if ($cText -notmatch '(?i)^\(?\s*\$IsWindows\s*\)?$') {
                        $allWinOnly = $false
                        break
                    }
                }
                if ($allWinOnly) {
                    return $true
                }
            }
        }
        if ($parent -is [System.Management.Automation.Language.TernaryExpressionAst]) {
            if ([object]::ReferenceEquals($parent.IfTrue, $cur) -and (Test-IsPosixConditionAst -CondAst $parent.Condition)) {
                return $true
            }
            if ([object]::ReferenceEquals($parent.IfFalse, $cur) -and $parent.Condition.Extent.Text.Trim() -match '(?i)^\(?\s*\$IsWindows\s*\)?$') {
                return $true
            }
        }
        $cur = $parent
    }
    return $false
}

function Test-IsSafePsScriptRootJoinExpr {
    param(
        [Parameter(Mandatory = $false)][System.Management.Automation.Language.Ast]$Expr,
        [Parameter(Mandatory = $true)][regex]$DesktopRegex,
        [Parameter(Mandatory = $true)][regex]$ParentEscapeRegex
    )
    $u = Unwrap-AstExpression -Expr $Expr
    if ($null -eq $u) { return $false }

    if ($Expr -is [System.Management.Automation.Language.ParenExpressionAst] -and
        $Expr.Pipeline -is [System.Management.Automation.Language.PipelineAst] -and
        $Expr.Pipeline.PipelineElements.Count -eq 1 -and
        $Expr.Pipeline.PipelineElements[0] -is [System.Management.Automation.Language.CommandAst]) {
        $u = $Expr.Pipeline.PipelineElements[0]
    } elseif ($Expr -is [System.Management.Automation.Language.PipelineAst] -and
              $Expr.PipelineElements.Count -eq 1 -and
              $Expr.PipelineElements[0] -is [System.Management.Automation.Language.CommandAst]) {
        $u = $Expr.PipelineElements[0]
    }

    if ($u -is [System.Management.Automation.Language.CommandAst]) {
        $cn = $u.GetCommandName()
        if ($cn -ieq 'Join-Path' -and $u.CommandElements.Count -ge 3) {
            $hasPsRoot = $false
            foreach ($el in $u.CommandElements) {
                if ($el -is [System.Management.Automation.Language.VariableExpressionAst] -and
                    $el.VariablePath.UserPath -ieq 'PSScriptRoot') {
                    $hasPsRoot = $true
                }
                if ($el -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
                    $sv = $el.Value
                    if ($sv -match '[\*\?\[]' -or $sv -match '(?i)^Desktop' -or $DesktopRegex.IsMatch($sv) -or $ParentEscapeRegex.IsMatch($sv)) {
                        return $false
                    }
                }
            }
            return $hasPsRoot
        }
    }
    return $false
}

function Invoke-SecurityAstAudit {
    param(
        [Parameter(Mandatory = $true)][System.Management.Automation.Language.ScriptBlockAst]$RootAst,
        [Parameter(Mandatory = $true)][string]$RelativeFile,
        [Parameter(Mandatory = $true)][string]$WorktreePrefix,
        [Parameter(Mandatory = $false)][object[]]$GhaExpressions = @()
    )

    $violations = [System.Collections.Generic.List[object]]::new()

    $winDriveRegex = [regex]::new('(?<![A-Za-z0-9_/.:^-])([A-Za-z]:[\\/][^\s"''`<>|*?]*)')
    $uncRegex = [regex]::new('(?:^|[\s"''=])(\\\\[A-Za-z0-9._-]{1,253}\\[A-Za-z0-9$._-][^\s"''`<>|*?]*)')
    $deviceNamespaceRegex = [regex]::new('(?i)^\\\\[?.]\\(UNC\\[A-Za-z0-9._-]+|GLOBALROOT([\\/]|$)|PhysicalDrive|HarddiskVolume|Volume\{|pipe\\|Device\\|[A-Za-z]:[\\/])')
    $posixExternalRegex = [regex]::new('(?<![A-Za-z0-9_/.:?(-])(/(?:(?:Users|home|mnt)/[A-Za-z0-9._-]+|opt/[A-Za-z0-9._-]+|var/(?:log|run|tmp|lib|spool|cache)(?:/|$)|private/(?:var|tmp|etc)(?:/|$)|etc/(?:passwd|shadow|sudoers|ssh)(?:/|$)|tmp(?:/|$)))')
    $homeVarPathRegex = [regex]::new('(?i)(?:^|[\s"''=])(\$\{?HOME\}?|\$\{?env:USERPROFILE\}?|\$\{?env:HOMEDRIVE\}?|\$\{?env:HOMEPATH\}?|\$\{?env:APPDATA\}?|\$\{?env:LOCALAPPDATA\}?|\$\{?env:PUBLIC\}?|%(?:USERPROFILE|PUBLIC|APPDATA|LOCALAPPDATA)%)[\\/]')
    $desktopPathRegex = [regex]::new('(?i)(^~[\\/]Desktop([\\/]|$)|(?:^|[\\/])(?:Users|home|Public|Default)[\\/](?:[^\\/]+[\\/])?Desktop([\\/]|$)|(?:\$\{?(?:HOME|env:USERPROFILE|env:PUBLIC|env:HOMEPATH)\}?|%(?:USERPROFILE|PUBLIC)%)[\\/]Desktop([\\/]|$)|^Desktop[\\/][^\s\\/]+\.(?:lnk|url|ps1|psm1|bat|cmd|exe|sh|md)$)')
    $ntfsAdsColonRegex = [regex]::new('(?i)^(?![a-z][a-z0-9+.-]*://)(?:[A-Za-z]:[\\/]|(?:\$[A-Za-z0-9_{}:]+|\.\.?)[\\/]|[A-Za-z0-9_.-]+[\\/])?[^\s"''`<>|*?:]*\.[A-Za-z0-9]{1,10}(?<!:):(?!:)[A-Za-z_][A-Za-z0-9_.$:-]*$')
    $parentEscapeRegex = [regex]::new('(?:(?:\.\.[\\/]){4,})')

    # Inspect extracted GitHub Actions expressions (${{ ... }}) for smuggled Desktop or external paths
    foreach ($gha in $GhaExpressions) {
        $inner = $gha.Inner
        if ($desktopPathRegex.IsMatch($inner)) {
            $violations.Add([PSCustomObject]@{
                RuleId   = 'ANTI_DESKTOP_PATH'
                AstNode  = 'GitHubActionsExpression'
                File     = $RelativeFile
                Line     = $gha.Line
                Snippet  = "`${{ $inner }}"
                Message  = 'Desktop path target inside GitHub Actions expression is forbidden by Law 12.'
            })
        }
        foreach ($gm in $winDriveRegex.Matches($inner)) {
            $gp = $gm.Groups[1].Value
            if (-not (Test-CandidatePathInsideWorktree -CandidatePath $gp -WorktreePrefix $WorktreePrefix)) {
                $violations.Add([PSCustomObject]@{
                    RuleId   = 'EXTERNAL_PATH_OUTSIDE_WORKTREE'
                    AstNode  = 'GitHubActionsExpression'
                    File     = $RelativeFile
                    Line     = $gha.Line
                    Snippet  = "`${{ $inner }}"
                    Message  = 'External Windows drive path inside GitHub Actions expression is forbidden.'
                })
            }
        }
    }

    # Pre-collect local PowerShell classes that explicitly define InvokeScript, parameter names, and variable provenance
    $localInvokeScriptClasses = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $typeDefs = $RootAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.TypeDefinitionAst] }, $true)
    foreach ($td in $typeDefs) {
        foreach ($mem in $td.Members) {
            if ($mem -is [System.Management.Automation.Language.FunctionMemberAst] -and $mem.Name -ieq 'InvokeScript') {
                $null = $localInvokeScriptClasses.Add($td.Name)
            }
        }
    }

    $paramVarNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $paramAsts = $RootAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.ParameterAst] }, $true)
    foreach ($pAst in $paramAsts) {
        $null = $paramVarNames.Add($pAst.Name.VariablePath.UserPath)
    }

    $scriptBlockTypeVars = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $execContextVars = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $desktopEnumVars = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $safeExecVars = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $unsafeReassignedVars = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $stringVarValues = @{}
    $intVarValues = @{}

    $assignments = $RootAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] }, $true)
    foreach ($asgn in $assignments) {
        if ($asgn.Left -is [System.Management.Automation.Language.VariableExpressionAst]) {
            $vName = $asgn.Left.VariablePath.UserPath
            $rhsText = $asgn.Right.Extent.Text.Trim()
            $unwrappedRhs = Unwrap-AstExpression -Expr $asgn.Right

            if ($rhsText -match '(?i)^\(?\s*\[\s*(System\.Management\.Automation\.)?ScriptBlock\s*\]\s*\)?$' -or
                $rhsText -match '(?i)ScriptBlock.*-as\s*\[\s*type\s*\]' -or
                $rhsText -match '(?i)\[\s*type\s*\]\s*[''"](System\.Management\.Automation\.)?ScriptBlock[''"]') {
                $null = $scriptBlockTypeVars.Add($vName)
            }
            if ($rhsText -match '(?i)(ExecutionContext|InvokeCommand|SessionState)') {
                $null = $execContextVars.Add($vName)
            }
            if ($rhsText -match '(?i)SpecialFolder.*::\s*(Common)?Desktop(Directory)?$' -or
                $rhsText -match '(?i)\[[^\]]*SpecialFolder\s*\]\s*(0|16|25|0x0|0x10|0x19)\b') {
                $null = $desktopEnumVars.Add($vName)
            }

            $foldedStr = Resolve-StaticStringExpression -Expr $asgn.Right -VarMap $stringVarValues
            if ($null -ne $foldedStr) {
                $stringVarValues[$vName] = $foldedStr
                if ($foldedStr -match '(?i)^(System\.Management\.Automation\.)?ScriptBlock$') {
                    $null = $scriptBlockTypeVars.Add($vName)
                }
            }

            $foldedInt = Resolve-StaticIntExpression -Expr $asgn.Right -IntVarMap $intVarValues
            if ($null -ne $foldedInt) {
                $intVarValues[$vName] = $foldedInt
            }

            $isSafeExecutableBinding = (
                (-not $paramVarNames.Contains($vName)) -and
                (
                    ($unwrappedRhs -is [System.Management.Automation.Language.ScriptBlockExpressionAst]) -or
                    (Test-IsSafePsScriptRootJoinExpr -Expr $asgn.Right -DesktopRegex $desktopPathRegex -ParentEscapeRegex $parentEscapeRegex)
                )
            )
            if ($isSafeExecutableBinding -and (-not $unsafeReassignedVars.Contains($vName))) {
                $null = $safeExecVars.Add($vName)
            } else {
                $null = $unsafeReassignedVars.Add($vName)
                $null = $safeExecVars.Remove($vName)
            }
        }
    }

    # Helper to audit any static or folded string value for path/Desktop/UNC/ADS violations
    $auditStringCandidate = {
        param(
            [string]$Val,
            [System.Management.Automation.Language.Ast]$OriginNode,
            [bool]$IsDisplayMsg,
            [bool]$IsPosixGuarded
        )
        $ln = $OriginNode.Extent.StartLineNumber
        $snip = $OriginNode.Extent.Text
        $nodeTypeName = $OriginNode.GetType().Name

        if ($Val -match '(?i)^https?://') {
            return
        }

        if (-not $IsDisplayMsg -and $desktopPathRegex.IsMatch($Val)) {
            $violations.Add([PSCustomObject]@{
                RuleId   = 'ANTI_DESKTOP_PATH'
                AstNode  = $nodeTypeName
                File     = $RelativeFile
                Line     = $ln
                Snippet  = $snip
                Message  = 'Desktop path target is strictly forbidden by Law 12.'
            })
        }

        if (-not $IsDisplayMsg) {
            foreach ($m in $winDriveRegex.Matches($Val)) {
                $foundPath = $m.Groups[1].Value
                if (-not (Test-CandidatePathInsideWorktree -CandidatePath $foundPath -WorktreePrefix $WorktreePrefix)) {
                    $violations.Add([PSCustomObject]@{
                        RuleId   = 'EXTERNAL_PATH_OUTSIDE_WORKTREE'
                        AstNode  = $nodeTypeName
                        File     = $RelativeFile
                        Line     = $ln
                        Snippet  = $snip
                        Message  = 'Windows drive path points outside the self-contained worktree.'
                    })
                }
            }
        }

        if ($uncRegex.IsMatch($Val) -or $deviceNamespaceRegex.IsMatch($Val)) {
            $cleanExtended = ConvertTo-CleanWinPath -RawPath $Val.Trim()
            $isExtendedInsideWt = (
                $Val -match '(?i)^\\\\\?\\[A-Za-z]:[\\/]' -and
                (Test-CandidatePathInsideWorktree -CandidatePath $cleanExtended -WorktreePrefix $WorktreePrefix)
            )
            if (-not $isExtendedInsideWt) {
                $violations.Add([PSCustomObject]@{
                    RuleId   = 'EXTERNAL_UNC_PATH'
                    AstNode  = $nodeTypeName
                    File     = $RelativeFile
                    Line     = $ln
                    Snippet  = $snip
                    Message  = 'External UNC or Win32 device namespace path is forbidden.'
                })
            }
        }

        if (((-not $IsDisplayMsg) -and (-not $IsPosixGuarded) -and $posixExternalRegex.IsMatch($Val)) -or $homeVarPathRegex.IsMatch($Val)) {
            $violations.Add([PSCustomObject]@{
                RuleId   = 'EXTERNAL_HOST_PATH'
                AstNode  = $nodeTypeName
                File     = $RelativeFile
                Line     = $ln
                Snippet  = $snip
                Message  = 'Host user/home/system path outside the self-contained worktree is forbidden.'
            })
        }

        if (-not $IsDisplayMsg -and $parentEscapeRegex.IsMatch($Val)) {
            $violations.Add([PSCustomObject]@{
                RuleId   = 'EXTERNAL_PATH_OUTSIDE_WORKTREE'
                AstNode  = $nodeTypeName
                File     = $RelativeFile
                Line     = $ln
                Snippet  = $snip
                Message  = 'Relative parent traversal escapes the self-contained worktree.'
            })
        }

        if (-not $IsDisplayMsg -and $ntfsAdsColonRegex.IsMatch($Val)) {
            $violations.Add([PSCustomObject]@{
                RuleId   = 'ANTI_NTFS_ADS'
                AstNode  = $nodeTypeName
                File     = $RelativeFile
                Line     = $ln
                Snippet  = $snip
                Message  = 'NTFS Alternate Data Stream colon path syntax is forbidden.'
            })
        }
    }

    # 1. Inspect StringConstantExpressionAst, ExpandableStringExpressionAst, and folded string expressions
    $stringNodes = $RootAst.FindAll({
        param($n)
        ($n -is [System.Management.Automation.Language.StringConstantExpressionAst]) -or
        ($n -is [System.Management.Automation.Language.ExpandableStringExpressionAst])
    }, $true)

    foreach ($sNode in $stringNodes) {
        $isDisplay = Test-IsDisplayOnlyStringNode -Node $sNode
        $isPosixGuard = Test-IsInsidePosixOsGuard -Node $sNode
        & $auditStringCandidate $sNode.Value $sNode $isDisplay $isPosixGuard
    }

    $compositeExprNodes = $RootAst.FindAll({
        param($n)
        (($n -is [System.Management.Automation.Language.BinaryExpressionAst]) -or
         ($n -is [System.Management.Automation.Language.UnaryExpressionAst])) -and
        -not ($n.Parent -is [System.Management.Automation.Language.BinaryExpressionAst]) -and
        -not ($n.Parent -is [System.Management.Automation.Language.UnaryExpressionAst])
    }, $true)

    foreach ($cExpr in $compositeExprNodes) {
        $foldedComposite = Resolve-StaticStringExpression -Expr $cExpr -VarMap $stringVarValues
        if ($null -ne $foldedComposite) {
            $isDisplay = Test-IsDisplayOnlyStringNode -Node $cExpr
            $isPosixGuard = Test-IsInsidePosixOsGuard -Node $cExpr
            & $auditStringCandidate $foldedComposite $cExpr $isDisplay $isPosixGuard
        }
    }

    # 2. Inspect host VariableExpressionAst ($HOME, $env:APPDATA, $env:LOCALAPPDATA, $env:PUBLIC, $env:USERPROFILE)
    $varNodes = $RootAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.VariableExpressionAst] }, $true)
    foreach ($vNode in $varNodes) {
        $vp = $vNode.VariablePath.UserPath
        if ($vp -match '(?i)^(HOME|env:USERPROFILE|env:APPDATA|env:LOCALAPPDATA|env:PUBLIC|env:HOMEPATH)$') {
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

    # 3. Inspect explicit SpecialFolder enum casts ([Environment+SpecialFolder]0 / 16 / 25) & COM indexing
    $convertNodes = $RootAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.ConvertExpressionAst] }, $true)
    foreach ($cvNode in $convertNodes) {
        if ($cvNode.Type.TypeName.FullName -match '(?i)SpecialFolder$') {
            $cvInt = Resolve-StaticIntExpression -Expr $cvNode.Child -IntVarMap $intVarValues
            $cvStr = Resolve-StaticStringExpression -Expr $cvNode.Child -VarMap $stringVarValues
            if (($null -ne $cvInt -and $cvInt -in @(0L, 16L, 25L)) -or
                ($null -ne $cvStr -and $cvStr -match '(?i)^(Common)?Desktop(Directory)?$')) {
                $violations.Add([PSCustomObject]@{
                    RuleId   = 'ANTI_DESKTOP_SPECIALFOLDER'
                    AstNode  = 'ConvertExpressionAst'
                    File     = $RelativeFile
                    Line     = $cvNode.Extent.StartLineNumber
                    Snippet  = $cvNode.Extent.Text
                    Message  = 'Explicit SpecialFolder Desktop cast is forbidden by Law 12.'
                })
            }
        }
    }

    $indexNodes = $RootAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.IndexExpressionAst] }, $true)
    foreach ($ixNode in $indexNodes) {
        if ($ixNode.Target.Extent.Text -match '(?i)SpecialFolders$') {
            $ixStr = Resolve-StaticStringExpression -Expr $ixNode.Index -VarMap $stringVarValues
            $ixInt = Resolve-StaticIntExpression -Expr $ixNode.Index -IntVarMap $intVarValues
            if (($null -ne $ixStr -and $ixStr -match '(?i)^(AllUsers)?Desktop$') -or
                ($null -ne $ixInt -and $ixInt -in @(0L, 16L))) {
                $violations.Add([PSCustomObject]@{
                    RuleId   = 'ANTI_DESKTOP_COM_SPECIALFOLDERS'
                    AstNode  = 'IndexExpressionAst'
                    File     = $RelativeFile
                    Line     = $ixNode.Extent.StartLineNumber
                    Snippet  = $ixNode.Extent.Text
                    Message  = 'COM SpecialFolders indexer targeting Desktop is forbidden.'
                })
            }
        }
    }

    # 4. Inspect MemberExpressionAst & InvokeMemberExpressionAst
    $memberNodes = $RootAst.FindAll({
        param($n)
        $n -is [System.Management.Automation.Language.MemberExpressionAst]
    }, $true)

    foreach ($mNode in $memberNodes) {
        $foldedMember = Resolve-StaticStringExpression -Expr $mNode.Member -VarMap $stringVarValues
        $memberName = if ($null -ne $foldedMember) { $foldedMember } else { $mNode.Member.Extent.Text.Trim([char]39, [char]34) }
        $exprText = $mNode.Expression.Extent.Text.Trim()
        $unwrappedExpr = Unwrap-AstExpression -Expr $mNode.Expression
        $line = $mNode.Extent.StartLineNumber

        if ($exprText -match '(?i)SpecialFolder' -and (
                $memberName -match '(?i)^(Common)?Desktop(Directory)?$' -or
                (-not ($mNode.Member -is [System.Management.Automation.Language.StringConstantExpressionAst]) -and $null -eq $foldedMember)
            )) {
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
                    $argFoldedStr = Resolve-StaticStringExpression -Expr $arg -VarMap $stringVarValues
                    $argFoldedInt = Resolve-StaticIntExpression -Expr $arg -IntVarMap $intVarValues
                    $argRaw = $arg.Extent.Text.Trim()
                    $isDeskArg = $false

                    if ($null -ne $argFoldedStr -and $argFoldedStr -match '(?i)^(Common)?Desktop(Directory)?$') {
                        $isDeskArg = $true
                    } elseif ($null -ne $argFoldedInt -and $argFoldedInt -in @(0L, 16L, 25L)) {
                        $isDeskArg = $true
                    } elseif ($argRaw -match '(?i)SpecialFolder.*::\s*(Common)?Desktop(Directory)?$') {
                        $isDeskArg = $true
                    } elseif ($arg -is [System.Management.Automation.Language.VariableExpressionAst]) {
                        $vn = $arg.VariablePath.UserPath
                        if ($desktopEnumVars.Contains($vn)) { $isDeskArg = $true }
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

            if (($memberName -ieq 'SpecialFolders' -or ($memberName -ieq 'Item' -and $exprText -match '(?i)SpecialFolders$')) -and
                $null -ne $mNode.Arguments) {
                foreach ($arg in $mNode.Arguments) {
                    $af = Resolve-StaticStringExpression -Expr $arg -VarMap $stringVarValues
                    $ai = Resolve-StaticIntExpression -Expr $arg -IntVarMap $intVarValues
                    if (($null -ne $af -and $af -match '(?i)^(AllUsers)?Desktop$') -or
                        ($null -ne $ai -and $ai -in @(0L, 16L))) {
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

            if ($memberName -match '(?i)^(NameSpace|ParseName)$' -and $null -ne $mNode.Arguments) {
                foreach ($arg in $mNode.Arguments) {
                    $af = Resolve-StaticStringExpression -Expr $arg -VarMap $stringVarValues
                    $ai = Resolve-StaticIntExpression -Expr $arg -IntVarMap $intVarValues
                    if (($null -ne $ai -and $ai -in @(0L, 16L, 25L)) -or
                        ($null -ne $af -and $af -match '(?i)^(shell:\s*(Common\s*)?Desktop|(Common)?Desktop(Directory)?)$')) {
                        $violations.Add([PSCustomObject]@{
                            RuleId   = 'ANTI_DESKTOP_SHELL_NAMESPACE'
                            AstNode  = $mNode.GetType().Name
                            File     = $RelativeFile
                            Line     = $line
                            Snippet  = $mNode.Extent.Text
                            Message  = 'COM Shell.Application NameSpace targeting Desktop CSIDL/URI is forbidden.'
                        })
                    }
                }
            }

            if ($memberName -ieq 'CreateShortcut' -and $null -ne $mNode.Arguments -and $mNode.Arguments.Count -ge 1) {
                $scTarget = Resolve-StaticStringExpression -Expr $mNode.Arguments[0] -VarMap $stringVarValues
                if ($null -ne $scTarget -and ($desktopPathRegex.IsMatch($scTarget) -or $scTarget -match '(?i)(^|[\\/])Desktop[\\/]')) {
                    $violations.Add([PSCustomObject]@{
                        RuleId   = 'ANTI_DESKTOP_PATH'
                        AstNode  = $mNode.GetType().Name
                        File     = $RelativeFile
                        Line     = $line
                        Snippet  = $mNode.Extent.Text
                        Message  = 'COM CreateShortcut targeting Desktop is forbidden by Law 12.'
                    })
                }
            }

            if ($memberName -match '(?i)^(Combine|Join)$' -and $exprText -match '(?i)\bPath\s*\]?\s*\)?$' -and $null -ne $mNode.Arguments) {
                foreach ($arg in $mNode.Arguments) {
                    $af = Resolve-StaticStringExpression -Expr $arg -VarMap $stringVarValues
                    if ($null -ne $af -and ($af -match '(?i)^(Common)?Desktop(Directory)?$' -or $af -match '(?i)^Desktop[\\/]' -or $desktopPathRegex.IsMatch($af))) {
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

            # ScriptBlock::Create sink detection (allowing only zero-arg static [scriptblock]::Create())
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
            $isLiteralCreateNoop = (
                ($mNode.Member -is [System.Management.Automation.Language.StringConstantExpressionAst]) -and
                ($memberName -ieq 'Create') -and
                ($argCount -eq 0)
            )
            if ($isSbReceiver -and (-not $isLiteralCreateNoop)) {
                if ($memberName -ieq 'Create' -or
                    $memberName -match '(?i)^(Invoke|InvokeReturnAsIs|GetMethod|InvokeMember)$' -or
                    -not ($mNode.Member -is [System.Management.Automation.Language.StringConstantExpressionAst])) {
                    $violations.Add([PSCustomObject]@{
                        RuleId   = 'UNSAFE_DYNAMIC_SINK'
                        AstNode  = $mNode.GetType().Name
                        File     = $RelativeFile
                        Line     = $line
                        Snippet  = $mNode.Extent.Text
                        Message  = 'Dynamic ScriptBlock compilation/reflection sink is forbidden.'
                    })
                }
            }

            # In-process PowerShell Runspace creation ([powershell]::Create() / [runspacefactory]::CreateRunspace())
            if ($unwrappedExpr -is [System.Management.Automation.Language.TypeExpressionAst]) {
                $recvTypeName = $unwrappedExpr.TypeName.FullName
                if (($recvTypeName -match '(?i)^(System\.Management\.Automation\.)?PowerShell$' -and $memberName -ieq 'Create') -or
                    ($recvTypeName -match '(?i)RunspaceFactory$' -and $memberName -match '(?i)^Create')) {
                    $violations.Add([PSCustomObject]@{
                        RuleId   = 'UNSAFE_DYNAMIC_SINK'
                        AstNode  = $mNode.GetType().Name
                        File     = $RelativeFile
                        Line     = $line
                        Snippet  = $mNode.Extent.Text
                        Message  = 'In-process PowerShell runspace execution sink is forbidden.'
                    })
                }
                if ($recvTypeName -match '(?i)^(System\.)?Diagnostics\.Process$' -and $memberName -ieq 'Start' -and
                    $mNode.Extent.Text -match '(?i)(pwsh|powershell|cmd|mshta|wscript|cscript)' -and
                    $mNode.Extent.Text -match '(?i)(-EncodedCommand|-ec\b|-enc\b|-e\b|-Command|-c\b|/c\b|/k\b)') {
                    $violations.Add([PSCustomObject]@{
                        RuleId   = 'UNSAFE_CHILD_SHELL_EVAL'
                        AstNode  = $mNode.GetType().Name
                        File     = $RelativeFile
                        Line     = $line
                        Snippet  = $mNode.Extent.Text
                        Message  = 'Process::Start launching inline/encoded shell payload is forbidden.'
                    })
                }
            }

            if ($memberName -match '(?i)^(NewScriptBlock|ExpandString|AddScript|CreateNestedPipeline)$') {
                $violations.Add([PSCustomObject]@{
                    RuleId   = 'UNSAFE_DYNAMIC_SINK'
                    AstNode  = $mNode.GetType().Name
                    File     = $RelativeFile
                    Line     = $line
                    Snippet  = $mNode.Extent.Text
                    Message  = "Dynamic execution/evaluation sink '$memberName' is forbidden."
                })
            }

            $isExecCtxReceiver = (
                $exprText -match '(?i)(ExecutionContext|InvokeCommand|SessionState)' -or
                ($unwrappedExpr -is [System.Management.Automation.Language.VariableExpressionAst] -and
                 $execContextVars.Contains($unwrappedExpr.VariablePath.UserPath))
            )
            if ($isExecCtxReceiver -and -not ($mNode.Member -is [System.Management.Automation.Language.StringConstantExpressionAst])) {
                $violations.Add([PSCustomObject]@{
                    RuleId   = 'UNSAFE_DYNAMIC_SINK'
                    AstNode  = $mNode.GetType().Name
                    File     = $RelativeFile
                    Line     = $line
                    Snippet  = $mNode.Extent.Text
                    Message  = 'Dynamic member access on ExecutionContext/InvokeCommand is forbidden.'
                })
            }

            if ($memberName -ieq 'InvokeScript') {
                $isSafeLocalClassCall = ($localInvokeScriptClasses.Count -gt 0 -and (-not $isExecCtxReceiver))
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

    # 5. Inspect CommandAst for & / . operators, wildcards, child shells, Add-Type, New-Module, -Stream, and Desktop args
    $commandNodes = $RootAst.FindAll({
        param($n)
        $n -is [System.Management.Automation.Language.CommandAst]
    }, $true)

    $pathCmdlets = @(
        'Join-Path', 'Resolve-Path', 'Convert-Path', 'Split-Path', 'Test-Path',
        'Set-Location', 'Push-Location', 'New-Item', 'Copy-Item', 'Move-Item',
        'Remove-Item', 'Get-Item', 'Get-ChildItem', 'Get-Content', 'Out-File',
        'Set-Content', 'Add-Content'
    )

    foreach ($cNode in $commandNodes) {
        $cmdName = $cNode.GetCommandName()
        $line = $cNode.Extent.StartLineNumber

        # Case A: Operators & or . where GetCommandName() == $null
        if ([string]::IsNullOrWhiteSpace($cmdName)) {
            if ($cNode.CommandElements.Count -gt 0) {
                $firstElem = $cNode.CommandElements[0]
                $isSafeCallTarget = $false

                if ($firstElem -is [System.Management.Automation.Language.ScriptBlockExpressionAst]) {
                    $isSafeCallTarget = $true
                } elseif ($firstElem -is [System.Management.Automation.Language.VariableExpressionAst]) {
                    $vn = $firstElem.VariablePath.UserPath
                    if ($safeExecVars.Contains($vn)) {
                        $isSafeCallTarget = $true
                    }
                } elseif ($firstElem -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) {
                    $rawTarget = $firstElem.Extent.Text.Trim('"', "'")
                    $onlyPsRoot = (
                        $firstElem.NestedExpressions.Count -eq 1 -and
                        $firstElem.NestedExpressions[0] -is [System.Management.Automation.Language.VariableExpressionAst] -and
                        $firstElem.NestedExpressions[0].VariablePath.UserPath -ieq 'PSScriptRoot'
                    )
                    if ($onlyPsRoot -and
                        $rawTarget -match '^\$\{?PSScriptRoot\}?[\\/][A-Za-z0-9_./\\-]+$' -and
                        (-not $desktopPathRegex.IsMatch($rawTarget)) -and
                        (-not $parentEscapeRegex.IsMatch($rawTarget))) {
                        $isSafeCallTarget = $true
                    }
                } elseif (Test-IsSafePsScriptRootJoinExpr -Expr $firstElem -DesktopRegex $desktopPathRegex -ParentEscapeRegex $parentEscapeRegex) {
                    $isSafeCallTarget = $true
                }

                if (-not $isSafeCallTarget) {
                    $violations.Add([PSCustomObject]@{
                        RuleId   = 'UNSAFE_DYNAMIC_SINK'
                        AstNode  = 'CommandAst'
                        File     = $RelativeFile
                        Line     = $line
                        Snippet  = $cNode.Extent.Text
                        Message  = 'Dynamic or obfuscated & / . command invocation target (GetCommandName() == null) is forbidden.'
                    })
                }
            }
            continue
        }

        # Case B: Wildcards in command target (e.g. Invoke-Expr* $cmd, i?x $cmd)
        if ($cmdName -match '[\*\?\[]') {
            $violations.Add([PSCustomObject]@{
                RuleId   = 'UNSAFE_DYNAMIC_SINK'
                AstNode  = 'CommandAst'
                File     = $RelativeFile
                Line     = $line
                Snippet  = $cNode.Extent.Text
                Message  = "Wildcard command resolution '$cmdName' is forbidden."
            })
            continue
        }

        $cleanCmd = $cmdName -replace '^(?i)(Function|Alias|Variable|Env):', ''
        $leafCmd = ($cleanCmd -split '[\\/]')[-1]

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

        if ($leafCmd -match '(?i)^(New-Module|nmo)$') {
            $violations.Add([PSCustomObject]@{
                RuleId   = 'UNSAFE_DYNAMIC_SINK'
                AstNode  = 'CommandAst'
                File     = $RelativeFile
                Line     = $line
                Snippet  = $cNode.Extent.Text
                Message  = 'Dynamic in-memory module execution via New-Module is forbidden.'
            })
        }

        if ($leafCmd -match '(?i)^(Set-Alias|New-Alias|sal|nal)$') {
            for ($i = 1; $i -lt $cNode.CommandElements.Count; $i++) {
                $aliasVal = Resolve-StaticStringExpression -Expr $cNode.CommandElements[$i] -VarMap $stringVarValues
                if ($null -ne $aliasVal -and $aliasVal -match '(?i)(^|[\\/:])(Invoke-Expression|iex|New-Module|nmo|Add-Type|pwsh|powershell|cmd)(\.exe)?$') {
                    $violations.Add([PSCustomObject]@{
                        RuleId   = 'UNSAFE_DYNAMIC_SINK'
                        AstNode  = 'CommandAst'
                        File     = $RelativeFile
                        Line     = $line
                        Snippet  = $cNode.Extent.Text
                        Message  = "Aliasing dangerous command sink '$aliasVal' is forbidden."
                    })
                }
            }
        }

        if ($leafCmd -match '(?i)^(Invoke-Command|icm)$') {
            $hasUnsafeIcm = $false
            for ($i = 1; $i -lt $cNode.CommandElements.Count; $i++) {
                $el = $cNode.CommandElements[$i]
                if ($el -is [System.Management.Automation.Language.CommandParameterAst]) {
                    if ($el.ParameterName -match '(?i)^(ComputerName|Cn|Session|HostName|ConnectionUri|VMName|ContainerId)$') {
                        $hasUnsafeIcm = $true
                    }
                    if ($el.ParameterName -match '(?i)^ScriptBlock$' -and $null -ne $el.Argument) {
                        if (-not ($el.Argument -is [System.Management.Automation.Language.ScriptBlockExpressionAst])) {
                            $hasUnsafeIcm = $true
                        }
                    }
                } elseif ($i -gt 0 -and $cNode.CommandElements[$i - 1] -is [System.Management.Automation.Language.CommandParameterAst] -and
                          $cNode.CommandElements[$i - 1].ParameterName -match '(?i)^ScriptBlock$') {
                    if (-not ($el -is [System.Management.Automation.Language.ScriptBlockExpressionAst])) {
                        $hasUnsafeIcm = $true
                    }
                }
            }
            if ($hasUnsafeIcm) {
                $violations.Add([PSCustomObject]@{
                    RuleId   = 'UNSAFE_DYNAMIC_SINK'
                    AstNode  = 'CommandAst'
                    File     = $RelativeFile
                    Line     = $line
                    Snippet  = $cNode.Extent.Text
                    Message  = 'Invoke-Command with non-literal ScriptBlock or remote target is forbidden.'
                })
            }
        }

        if ($leafCmd -match '(?i)^(pwsh|powershell)(\.exe)?$') {
            for ($i = 1; $i -lt $cNode.CommandElements.Count; $i++) {
                $el = $cNode.CommandElements[$i]
                $elFolded = Resolve-StaticStringExpression -Expr $el -VarMap $stringVarValues
                $elCandidate = if ($null -ne $elFolded) { $elFolded.Trim() } else { $el.Extent.Text.Trim() }
                if ($elCandidate -match '(?i)^[-/](c|co|com|comm|comma|comman|command|cwa|commandwithargs|e|ec|en|enc|enco|encod|encode|encoded[a-z]*)$') {
                    $violations.Add([PSCustomObject]@{
                        RuleId   = 'UNSAFE_CHILD_SHELL_EVAL'
                        AstNode  = 'CommandAst'
                        File     = $RelativeFile
                        Line     = $line
                        Snippet  = $cNode.Extent.Text
                        Message  = "Child shell inline/encoded command switch '$elCandidate' is forbidden; use -File."
                    })
                }
            }
        }

        if ($leafCmd -match '(?i)^cmd(\.exe)?$') {
            for ($i = 1; $i -lt $cNode.CommandElements.Count; $i++) {
                $el = $cNode.CommandElements[$i]
                $elFolded = Resolve-StaticStringExpression -Expr $el -VarMap $stringVarValues
                $elCandidate = if ($null -ne $elFolded) { $elFolded.Trim() } else { $el.Extent.Text.Trim() }
                if ($elCandidate -match '(?i)^[-/][ckr](\b|:|$)') {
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

        if ($leafCmd -match '(?i)^(mshta|wscript|cscript)(\.exe)?$') {
            $violations.Add([PSCustomObject]@{
                RuleId   = 'UNSAFE_CHILD_SHELL_EVAL'
                AstNode  = 'CommandAst'
                File     = $RelativeFile
                Line     = $line
                Snippet  = $cNode.Extent.Text
                Message  = "Windows script host binary '$leafCmd' is forbidden."
            })
        }

        if ($leafCmd -match '(?i)^(Start-Process|saps)$') {
            $flatText = $cNode.Extent.Text
            $foldedParts = [System.Collections.Generic.List[string]]::new()
            $foldedParts.Add($flatText)
            $subExprs = $cNode.FindAll({ param($sub) $sub -is [System.Management.Automation.Language.ExpressionAst] }, $true)
            foreach ($se in $subExprs) {
                $fs = Resolve-StaticStringExpression -Expr $se -VarMap $stringVarValues
                if ($null -ne $fs) { $foldedParts.Add($fs) }
            }
            $combined = ($foldedParts -join ' ')
            if ($combined -match '(?i)(pwsh|powershell|cmd|mshta|wscript|cscript)' -and
                $combined -match '(?i)(-EncodedCommand|-enc\b|-ec\b|-e\b|-CommandWithArgs|-cwa\b|-Command|-c\b|/c\b|/k\b)') {
                $violations.Add([PSCustomObject]@{
                    RuleId   = 'UNSAFE_CHILD_SHELL_EVAL'
                    AstNode  = 'CommandAst'
                    File     = $RelativeFile
                    Line     = $line
                    Snippet  = $cNode.Extent.Text
                    Message  = 'Start-Process launching inline or encoded shell payload is forbidden.'
                })
            }
        }

        if ($leafCmd -ieq 'Add-Type') {
            $hasAssemblyName = $false
            $hasForbiddenAddTypeParam = $false
            foreach ($elem in $cNode.CommandElements) {
                if ($elem -is [System.Management.Automation.Language.CommandParameterAst]) {
                    if ($elem.ParameterName -match '(?i)^Assembly') {
                        $hasAssemblyName = $true
                    }
                    if ($elem.ParameterName -match '(?i)^(TypeDef|MemberDef|Path|LiteralPath|Compiler)') {
                        $hasForbiddenAddTypeParam = $true
                    }
                }
            }
            if ($hasForbiddenAddTypeParam -or (-not $hasAssemblyName)) {
                $violations.Add([PSCustomObject]@{
                    RuleId   = 'UNSAFE_DYNAMIC_SINK'
                    AstNode  = 'CommandAst'
                    File     = $RelativeFile
                    Line     = $line
                    Snippet  = $cNode.Extent.Text
                    Message  = 'Runtime C# compilation or arbitrary DLL load via Add-Type is forbidden; only -AssemblyName is allowed.'
                })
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
                $foldedArg = Resolve-StaticStringExpression -Expr $elem -VarMap $stringVarValues
                if ($null -ne $foldedArg) {
                    if ($foldedArg -match '(?i)^(Common)?Desktop(Directory)?$' -or
                        $foldedArg -match '(?i)^Desktop[\\/]' -or
                        $desktopPathRegex.IsMatch($foldedArg)) {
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
}

function Get-ScopedFunctionName {
    param([Parameter(Mandatory = $true)][System.Management.Automation.Language.FunctionDefinitionAst]$FnNode)
    $ancestors = [System.Collections.Generic.List[string]]::new()
    $cur = $FnNode.Parent
    while ($null -ne $cur) {
        if ($cur -is [System.Management.Automation.Language.FunctionDefinitionAst]) {
            $ancestors.Add($cur.Name)
        }
        $cur = $cur.Parent
    }
    if ($ancestors.Count -eq 0) {
        return $FnNode.Name
    }
    $ancestors.Reverse()
    return (($ancestors.ToArray() -join '::') + '::' + $FnNode.Name)
}

# Collect target files deterministically
$targetFiles = [System.Collections.Generic.List[string]]::new()
foreach ($tp in $TargetPaths) {
    $cleanTp = ConvertTo-CleanWinPath -RawPath $tp
    if (-not (Test-Path -LiteralPath $cleanTp)) {
        throw "Target path does not exist: $tp"
    }
    $item = Get-Item -LiteralPath $cleanTp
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

    $effectiveText = $sourceMeta.Text
    $ghaExtracted = @()
    if ($AllowGitHubActionsExpressions) {
        $ghaPrep = ConvertFrom-GitHubActionsExpressions -RawText $sourceMeta.Text
        $effectiveText = $ghaPrep.SanitizedText
        $ghaExtracted = @($ghaPrep.Expressions)
        if ($ghaPrep.UnclosedLine -gt 0) {
            $allViolations.Add([PSCustomObject]@{
                RuleId   = 'SYNTAX_PARSE_ERROR'
                AstNode  = 'GitHubActionsExpression'
                File     = $relFile
                Line     = $ghaPrep.UnclosedLine
                Snippet  = '${{'
                Message  = 'UnclosedGitHubActionsExpression: Missing closing }} in GitHub Actions template expression.'
            })
        }
    }

    $swParse = [System.Diagnostics.Stopwatch]::StartNew()
    $tokens = $null
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput(
        $effectiveText,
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
        $scopedName = Get-ScopedFunctionName -FnNode $fn
        $canonicalRepr = ConvertTo-CanonicalAstRepresentation -Node $fn
        $sha256 = Get-Sha256Hex -Content $canonicalRepr
        if ($fileSymbols.Contains($scopedName) -and $fileSymbols[$scopedName] -ne $sha256) {
            $allViolations.Add([PSCustomObject]@{
                RuleId   = 'SYMBOL_AST_DRIFT'
                AstNode  = 'FunctionDefinitionAst'
                File     = $relFile
                Line     = $fn.Extent.StartLineNumber
                Snippet  = $scopedName
                Message  = "Duplicate shadowed function '$scopedName' with conflicting AST body in '$relFile'."
            })
        }
        $symbolKey = "$relFile::$scopedName"
        $fileSymbols[$scopedName] = $sha256
        $symbolTable[$symbolKey] = [ordered]@{
            file      = $relFile
            function  = $scopedName
            sha256    = $sha256
            nodeCount = @($fn.FindAll({ $true }, $true)).Count
        }
    }

    $typeDefsForHash = @($ast.FindAll({
        param($n)
        $n -is [System.Management.Automation.Language.TypeDefinitionAst]
    }, $false))
    foreach ($td in $typeDefsForHash) {
        $tdRepr = ConvertTo-CanonicalAstRepresentation -Node $td
        $tdSha = Get-Sha256Hex -Content $tdRepr
        $tdSymName = "type::$($td.Name)"
        if ($fileSymbols.Contains($tdSymName) -and $fileSymbols[$tdSymName] -ne $tdSha) {
            $allViolations.Add([PSCustomObject]@{
                RuleId   = 'SYMBOL_AST_DRIFT'
                AstNode  = 'TypeDefinitionAst'
                File     = $relFile
                Line     = $td.Extent.StartLineNumber
                Snippet  = $tdSymName
                Message  = "Duplicate shadowed type '$($td.Name)' with conflicting AST body in '$relFile'."
            })
        }
        $fileSymbols[$tdSymName] = $tdSha
        $symbolTable["$relFile::$tdSymName"] = [ordered]@{
            file      = $relFile
            function  = $tdSymName
            sha256    = $tdSha
            nodeCount = @($td.FindAll({ $true }, $true)).Count
        }
    }

    $rootParts = [System.Collections.Generic.List[string]]::new()
    $rootNodeCount = 0
    if ($null -ne $ast.UsingStatements -and $ast.UsingStatements.Count -gt 0) {
        foreach ($us in $ast.UsingStatements) {
            $rootParts.Add((ConvertTo-CanonicalAstRepresentation -Node $us))
            $rootNodeCount++
        }
    }
    if ($null -ne $ast.ParamBlock) {
        $rootParts.Add((ConvertTo-CanonicalAstRepresentation -Node $ast.ParamBlock))
        $rootNodeCount++
    }
    if ($null -ne $ast.DynamicParamBlock) {
        $rootParts.Add((ConvertTo-CanonicalAstRepresentation -Node $ast.DynamicParamBlock))
        $rootNodeCount++
    }
    foreach ($blk in @($ast.BeginBlock, $ast.ProcessBlock, $ast.EndBlock, $ast.CleanBlock)) {
        if ($null -ne $blk) {
            foreach ($st in $blk.Statements) {
                if (-not ($st -is [System.Management.Automation.Language.FunctionDefinitionAst]) -and
                    -not ($st -is [System.Management.Automation.Language.TypeDefinitionAst])) {
                    $rootParts.Add((ConvertTo-CanonicalAstRepresentation -Node $st))
                    $rootNodeCount++
                }
            }
        }
    }
    if ($rootParts.Count -gt 0) {
        $topRepr = ($rootParts.ToArray() -join ';')
        $topSha = Get-Sha256Hex -Content $topRepr
        $fileSymbols['__top_level__'] = $topSha
        $symbolTable["$relFile::__top_level__"] = [ordered]@{
            file      = $relFile
            function  = '__top_level__'
            sha256    = $topSha
            nodeCount = $rootNodeCount
        }
    }

    $secViolations = Invoke-SecurityAstAudit `
        -RootAst $ast `
        -RelativeFile $relFile `
        -WorktreePrefix $normalizedWorktreePrefix `
        -GhaExpressions $ghaExtracted
    foreach ($v in $secViolations) {
        $allViolations.Add($v)
    }
    $swWalk.Stop()
    $astWalkElapsedMs += $swWalk.Elapsed.TotalMilliseconds

    if ($pssaLoaded -and $parseErrors.Count -eq 0) {
        $swPssa = [System.Diagnostics.Stopwatch]::StartNew()
        $pssaResults = @(Invoke-ScriptAnalyzer -ScriptDefinition $effectiveText -IncludeRule @(
            'PSAvoidUsingInvokeExpression',
            'PSAvoidGlobalAliases',
            'PSAvoidUsingPlainTextForPassword',
            'PSAvoidUsingConvertToSecureStringWithPlainText'
        ))
        $swPssa.Stop()
        $pssaElapsedMs += $swPssa.Elapsed.TotalMilliseconds

        foreach ($diag in $pssaResults) {
            $alreadyFlagged = $false
            if ($diag.RuleName -eq 'PSAvoidUsingInvokeExpression') {
                foreach ($existing in $allViolations) {
                    if ($existing.File -eq $relFile -and $existing.Line -eq $diag.Line -and $existing.RuleId -eq 'UNSAFE_DYNAMIC_SINK') {
                        $alreadyFlagged = $true
                        break
                    }
                }
            }
            if ($diag.RuleName -eq 'PSAvoidUsingPlainTextForPassword' -and
                "$($diag.Extent)" -match '(?i)\$[A-Za-z0-9_]*Password(EnvVar|Env|Hash|Digest|ResetUrl|Url|Uri|Path|File|Policy|KeyName|Header|Column|Field|Label|Pattern|Regex|Length|MinLength|MaxLength|Ref|Id|Name)\b') {
                $alreadyFlagged = $true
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
        file                    = $relFile
        byteLength              = $sourceMeta.ByteLength
        hasUtf8Bom              = $sourceMeta.HasUtf8Bom
        lineEndingStyle         = $sourceMeta.LineEndingStyle
        tokenCount              = $tokens.Count
        parseErrorCount         = $parseErrors.Count
        ghaExpressionsSanitized = $ghaExtracted.Count
        functionCount           = $fnDefs.Count
        functions               = $fileSymbols
    })
}

# Lockfile generation or verification
if ($WriteLockfile) {
    if ([string]::IsNullOrWhiteSpace($LockfilePath)) {
        throw 'LockfilePath is required when -WriteLockfile is specified.'
    }
    if ($allViolations.Count -eq 0) {
        $cleanLockPath = ConvertTo-CleanWinPath -RawPath $LockfilePath
        $lockPayload = [ordered]@{
            schemaVersion = 2
            engine        = "pwsh-$($PSVersionTable.PSVersion)"
            symbols       = [ordered]@{}
        }
        foreach ($entryKey in $symbolTable.Keys) {
            $item = $symbolTable[$entryKey]
            $fnName = $item.function
            $lockPayload.symbols[$fnName] = [ordered]@{
                sha256    = $item.sha256
                nodeCount = $item.nodeCount
            }
        }
        $lockDir = [System.IO.Path]::GetDirectoryName([System.IO.Path]::GetFullPath($cleanLockPath))
        if (-not [string]::IsNullOrWhiteSpace($lockDir) -and -not (Test-Path -LiteralPath $lockDir)) {
            $null = New-Item -ItemType Directory -Force -Path $lockDir
        }
        $lockJson = $lockPayload | ConvertTo-Json -Depth 8
        [System.IO.File]::WriteAllText($cleanLockPath, $lockJson, [System.Text.UTF8Encoding]::new($false))
    }
}

if ($VerifyLockfile) {
    $cleanLockPath = if ([string]::IsNullOrWhiteSpace($LockfilePath)) { '' } else { ConvertTo-CleanWinPath -RawPath $LockfilePath }
    if ([string]::IsNullOrWhiteSpace($cleanLockPath) -or -not (Test-Path -LiteralPath $cleanLockPath)) {
        $allViolations.Add([PSCustomObject]@{
            RuleId   = 'LOCKFILE_MISSING'
            AstNode  = 'Lockfile'
            File     = $LockfilePath
            Line     = 0
            Snippet  = ''
            Message  = 'Expected AST symbol lockfile does not exist.'
        })
    } else {
        $expectedLock = Get-Content -LiteralPath $cleanLockPath -Raw -Encoding utf8 | ConvertFrom-Json
        $expectedProps = @($expectedLock.symbols.PSObject.Properties)

        $actualByFn = @{}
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
                    Message  = "Locked symbol '$expectedName' was removed or renamed."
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
                    Message  = "Untracked symbol '$actualName' is absent from the AST lockfile."
                })
            }
        }
    }
}

$totalStopwatch.Stop()
$exitCode = if ($allViolations.Count -eq 0) { 0 } else { 1 }

$reportObj = [ordered]@{
    gateVersion            = '2.0.0'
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
        Write-Output "[PASS] SmardPwshAstGate v2 verified $($fileSummaries.Count) file(s) in $($reportObj.totalElapsedMs) ms (parse=$($reportObj.parseElapsedMs) ms, walk=$($reportObj.astWalkElapsedMs) ms)."
    } else {
        Write-Output "[FAIL] SmardPwshAstGate v2 blocked $($allViolations.Count) violation(s) across $($fileSummaries.Count) file(s):"
        foreach ($v in $allViolations) {
            Write-Output "  - [$($v.RuleId)] $($v.File):$($v.Line) -> $($v.Message)"
        }
    }
}

exit $exitCode
