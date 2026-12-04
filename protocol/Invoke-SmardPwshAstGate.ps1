#Requires -Version 7.2
<#
.SYNOPSIS
    Remediated PowerShell 7 AST & Block-Identity Deterministic Gate (protocol/Invoke-SmardPwshAstGate.ps1).
.DESCRIPTION
    Fixes all C05 findings:
    1. Preserves ScriptRequirements (#Requires), Attributes, UsingStatements, ParamBlock, DynamicParamBlock,
       and explicit per-block identity (begin, process, end, clean + Unnamed flag + Traps + Statements)
       in __top_level__ canonical AST SHA-256 (eliminating the begin->process hash collision).
    2. Namespaces lockfile symbol keys as '<relFile>::<symbol>' so multi-file directories never collide
       on '__top_level__', while flagging duplicate global functions across module files.
    3. Enumerates .ps1, .psm1, and .psd1 (enforcing CheckRestrictedLanguage on .psd1 data manifests),
       fails closed (exit 1) when TargetPaths matches zero files, and fails closed (exit 1) when
       PSScriptAnalyzer >= 1.25.0 is unavailable unless -SkipPSScriptAnalyzer is explicitly passed.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string[]]$TargetPaths,
    [string]$BaseDir = '',
    [string]$LockfilePath = '',
    [switch]$WriteLockfile,
    [switch]$VerifyLockfile,
    [switch]$SkipPSScriptAnalyzer
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-Sha256Hex {
    param([Parameter(Mandatory)][string]$Content)
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Content)
    return [System.BitConverter]::ToString(
        [System.Security.Cryptography.SHA256]::HashData($bytes)
    ).Replace('-', '').ToLowerInvariant()
}

function ConvertTo-CanonicalAstRepresentation {
    param([Parameter(Mandatory)][System.Management.Automation.Language.Ast]$Node)

    if ($Node -is [System.Management.Automation.Language.ScriptBlockAst]) {
        $sbParts = [System.Collections.Generic.List[string]]::new()
        if ($null -ne $Node.Attributes -and $Node.Attributes.Count -gt 0) {
            foreach ($a in $Node.Attributes) { $sbParts.Add("attr:" + (ConvertTo-CanonicalAstRepresentation -Node $a)) }
        }
        if ($null -ne $Node.ParamBlock) {
            $sbParts.Add("param:" + (ConvertTo-CanonicalAstRepresentation -Node $Node.ParamBlock))
        }
        if ($null -ne $Node.DynamicParamBlock) {
            $sbParts.Add("dynparam:" + (ConvertTo-CanonicalAstRepresentation -Node $Node.DynamicParamBlock))
        }
        foreach ($entry in @(
            @{ Name = 'begin';   Blk = $Node.BeginBlock },
            @{ Name = 'process'; Blk = $Node.ProcessBlock },
            @{ Name = 'end';     Blk = $Node.EndBlock },
            @{ Name = 'clean';   Blk = $Node.CleanBlock }
        )) {
            $b = $entry.Blk
            if ($null -ne $b) {
                $uTag = if ($b.Unnamed) { 'unnamed' } else { 'explicit' }
                $items = [System.Collections.Generic.List[string]]::new()
                if ($null -ne $b.Traps) {
                    foreach ($tr in $b.Traps) { $items.Add("trap:" + (ConvertTo-CanonicalAstRepresentation -Node $tr)) }
                }
                foreach ($st in $b.Statements) {
                    $items.Add((ConvertTo-CanonicalAstRepresentation -Node $st))
                }
                if ($items.Count -gt 0 -or (-not $b.Unnamed)) {
                    $sbParts.Add("$($entry.Name)[$uTag]:(" + ($items.ToArray() -join ';') + ")")
                }
            }
        }
        return "ScriptBlock{" + ($sbParts.ToArray() -join '|') + "}"
    }

    if ($Node -is [System.Management.Automation.Language.FunctionDefinitionAst]) {
        $hdr = "Func[filter=$($Node.IsFilter),wf=$($Node.IsWorkflow),name=$($Node.Name)]"
        $prms = if ($null -ne $Node.Parameters) {
            ($Node.Parameters | ForEach-Object { ConvertTo-CanonicalAstRepresentation -Node $_ }) -join ','
        } else { '' }
        return "${hdr}(${prms})->" + (ConvertTo-CanonicalAstRepresentation -Node $Node.Body)
    }

    if ($Node -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
        $normVal = $Node.Value.Replace("`r`n", "`n").Replace("`r", "`n")
        return "Str[$($Node.StringConstantType):$normVal]"
    }

    if ($Node -is [System.Management.Automation.Language.ConstantExpressionAst]) {
        return "Const[$($Node.Value.GetType().FullName):$($Node.Value)]"
    }

    if ($Node -is [System.Management.Automation.Language.VariableExpressionAst]) {
        return "Var[splat=$($Node.Splatted):$($Node.VariablePath.UserPath.ToLowerInvariant())]"
    }

    if ($Node -is [System.Management.Automation.Language.BinaryExpressionAst]) {
        $l = ConvertTo-CanonicalAstRepresentation -Node $Node.Left
        $r = ConvertTo-CanonicalAstRepresentation -Node $Node.Right
        return "Bin[$($Node.Operator)]($l,$r)"
    }

    if ($Node -is [System.Management.Automation.Language.AssignmentStatementAst]) {
        $l = ConvertTo-CanonicalAstRepresentation -Node $Node.Left
        $r = ConvertTo-CanonicalAstRepresentation -Node $Node.Right
        return "Assign[$($Node.Operator)]($l,$r)"
    }

    $childReprs = [System.Collections.Generic.List[string]]::new()
    $directChildren = $Node.FindAll({ param($n) $n.Parent -eq $Node }, $false)
    foreach ($ch in $directChildren) {
        $childReprs.Add((ConvertTo-CanonicalAstRepresentation -Node $ch))
    }
    if ($childReprs.Count -gt 0) {
        return "$($Node.GetType().Name)(" + ($childReprs.ToArray() -join ',') + ")"
    }

    $collapsed = ($Node.Extent.Text -replace '\s+', ' ').Trim()
    return "$($Node.GetType().Name)[$collapsed]"
}

$allViolations = [System.Collections.Generic.List[object]]::new()

# Check PSScriptAnalyzer availability fail-closed unless explicitly skipped
$pssaLoaded = $false
if (-not $SkipPSScriptAnalyzer) {
    $pssaMod = Get-Module -ListAvailable -Name 'PSScriptAnalyzer' | Where-Object { $_.Version -ge [version]'1.25.0' } | Select-Object -First 1
    if ($null -ne $pssaMod) {
        Import-Module -ModuleInfo $pssaMod -ErrorAction Stop
        $pssaLoaded = $true
    } else {
        $allViolations.Add([ordered]@{
            file    = '<engine>'
            line    = 1
            ruleId  = 'PSSA_ENGINE_UNAVAILABLE'
            message = 'PSScriptAnalyzer >= 1.25.0 is required unless -SkipPSScriptAnalyzer is explicitly specified.'
        })
    }
}

# Collect target files (.ps1, .psm1, .psd1)
$targetFiles = [System.Collections.Generic.List[System.IO.FileInfo]]::new()
$seenFull = @{}
foreach ($rawTarget in $TargetPaths) {
    if (-not (Test-Path -LiteralPath $rawTarget)) {
        $allViolations.Add([ordered]@{
            file    = $rawTarget
            line    = 1
            ruleId  = 'TARGET_PATH_NOT_FOUND'
            message = "Target path '$rawTarget' does not exist."
        })
        continue
    }
    $item = Get-Item -LiteralPath $rawTarget -Force
    if ($item.PSIsContainer) {
        $children = Get-ChildItem -LiteralPath $item.FullName -Recurse -File -Force |
            Where-Object { $_.Extension.ToLowerInvariant() -in @('.ps1', '.psm1', '.psd1') } |
            Sort-Object FullName
        foreach ($ch in $children) {
            if (-not $seenFull.ContainsKey($ch.FullName)) {
                $seenFull[$ch.FullName] = $true
                $targetFiles.Add($ch)
            }
        }
    } else {
        if ($item.Extension.ToLowerInvariant() -in @('.ps1', '.psm1', '.psd1')) {
            if (-not $seenFull.ContainsKey($item.FullName)) {
                $seenFull[$item.FullName] = $true
                $targetFiles.Add([System.IO.FileInfo]$item)
            }
        }
    }
}

if ($targetFiles.Count -eq 0) {
    $allViolations.Add([ordered]@{
        file    = '<targets>'
        line    = 1
        ruleId  = 'NO_TARGET_FILES_FOUND'
        message = 'Zero PowerShell (.ps1, .psm1, .psd1) files matched TargetPaths.'
    })
}

$effectiveBase = if ($BaseDir -and (Test-Path -LiteralPath $BaseDir)) {
    (Resolve-Path -LiteralPath $BaseDir).Path.TrimEnd('\', '/')
} elseif ($targetFiles.Count -gt 0) {
    $targetFiles[0].DirectoryName.TrimEnd('\', '/')
} else {
    (Get-Location).Path.TrimEnd('\', '/')
}

$symbolTable = [ordered]@{}
$globalFuncFirstSeen = @{}

foreach ($fileInfo in $targetFiles) {
    $fullPath = $fileInfo.FullName
    $relFile = if ($fullPath.StartsWith($effectiveBase, [System.StringComparison]::OrdinalIgnoreCase)) {
        $fullPath.Substring($effectiveBase.Length).TrimStart('\', '/').Replace('\', '/')
    } else {
        $fileInfo.Name
    }

    $rawBytes = [System.IO.File]::ReadAllBytes($fullPath)
    if (($rawBytes.Length -ge 2 -and $rawBytes[0] -eq 0xFF -and $rawBytes[1] -eq 0xFE) -or
        ($rawBytes.Length -ge 2 -and $rawBytes[0] -eq 0xFE -and $rawBytes[1] -eq 0xFF)) {
        $allViolations.Add([ordered]@{
            file    = $relFile
            line    = 1
            ruleId  = 'UTF16_OR_UTF32_ENCODING_FORBIDDEN'
            message = 'UTF-16/UTF-32 PowerShell scripts are forbidden; use UTF-8 or UTF-8-BOM.'
        })
        continue
    }

    $tokens = $null
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($fullPath, [ref]$tokens, [ref]$parseErrors)

    if ($null -ne $parseErrors -and $parseErrors.Count -gt 0) {
        foreach ($pe in $parseErrors) {
            $allViolations.Add([ordered]@{
                file    = $relFile
                line    = $pe.Extent.StartLineNumber
                ruleId  = 'SYNTAX_PARSE_ERROR'
                message = $pe.Message
            })
        }
        continue
    }

    # Enforce restricted data language on .psd1 module manifests
    if ($fileInfo.Extension.Equals('.psd1', [System.StringComparison]::OrdinalIgnoreCase)) {
        try {
            $ast.CheckRestrictedLanguage([string[]]@(), [string[]]@(), $true)
        } catch {
            $allViolations.Add([ordered]@{
                file    = $relFile
                line    = 1
                ruleId  = 'PSD1_RESTRICTED_LANGUAGE_VIOLATION'
                message = $_.Exception.Message
            })
        }
    }

    # Security AST audit: block Invoke-Expression, [scriptblock]::Create, dynamic '& (<expr>)',
    # ConvertTo-SecureString -AsPlainText, Desktop paths, and NTFS ADS streams
    $cmdNodes = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)
    foreach ($cmd in $cmdNodes) {
        $cmdName = $cmd.GetCommandName()
        if ($cmdName -in @('Invoke-Expression', 'iex')) {
            $allViolations.Add([ordered]@{
                file    = $relFile
                line    = $cmd.Extent.StartLineNumber
                ruleId  = 'UNSAFE_DYNAMIC_SINK'
                message = "Forbidden dynamic execution sink '$cmdName'."
            })
        }
        if ($cmd.InvocationOperator -in @(
            [System.Management.Automation.Language.TokenKind]::Ampersand,
            [System.Management.Automation.Language.TokenKind]::Dot
        ) -and [string]::IsNullOrEmpty($cmdName)) {
            $allViolations.Add([ordered]@{
                file    = $relFile
                line    = $cmd.Extent.StartLineNumber
                ruleId  = 'UNSAFE_DYNAMIC_SINK'
                message = 'Dynamic computed call/dot-source operator (& / .) on non-literal expression.'
            })
        }
        if ($cmdName -eq 'ConvertTo-SecureString') {
            foreach ($el in $cmd.CommandElements) {
                if ($el -is [System.Management.Automation.Language.CommandParameterAst] -and
                    $el.ParameterName.Equals('AsPlainText', [System.StringComparison]::OrdinalIgnoreCase)) {
                    $allViolations.Add([ordered]@{
                        file    = $relFile
                        line    = $cmd.Extent.StartLineNumber
                        ruleId  = 'PLAINTEXT_SECURE_STRING_FORBIDDEN'
                        message = 'ConvertTo-SecureString -AsPlainText is forbidden.'
                    })
                }
            }
        }
    }

    $memberCalls = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.InvokeMemberExpressionAst] }, $true)
    foreach ($mc in $memberCalls) {
        $mName = $mc.Member.Extent.Text
        $exprTxt = $mc.Expression.Extent.Text
        if ($mName.Equals('Create', [System.StringComparison]::OrdinalIgnoreCase) -and $exprTxt -match '(?i)scriptblock') {
            $allViolations.Add([ordered]@{
                file    = $relFile
                line    = $mc.Extent.StartLineNumber
                ruleId  = 'UNSAFE_SCRIPTBLOCK_CREATE'
                message = '[scriptblock]::Create dynamic code generation is forbidden.'
            })
        }
    }

    $strNodes = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true)
    foreach ($sn in $strNodes) {
        $v = $sn.Value
        if ($v -match '(?i)(?:[A-Z]:[/\\]+Users[/\\]+[^/\\]+[/\\]+\x44esktop|SpecialFolder.*\x44esktop)') {
            $allViolations.Add([ordered]@{
                file    = $relFile
                line    = $sn.Extent.StartLineNumber
                ruleId  = 'FORBIDDEN_DESKTOP_TARGET'
                message = 'Desktop path reference is forbidden.'
            })
        }
        if ($v -match '(?i)\.[A-Za-z0-9]{1,5}:[A-Za-z0-9_$]+') {
            $allViolations.Add([ordered]@{
                file    = $relFile
                line    = $sn.Extent.StartLineNumber
                ruleId  = 'NTFS_ADS_STREAM_FORBIDDEN'
                message = 'NTFS Alternate Data Stream reference is forbidden.'
            })
        }
    }

    if ($pssaLoaded) {
        $pssaFindings = Invoke-ScriptAnalyzer -Path $fullPath -Severity @('Error', 'Warning')
        foreach ($pf in $pssaFindings) {
            $allViolations.Add([ordered]@{
                file    = $relFile
                line    = $pf.Line
                ruleId  = "PSSA_$($pf.RuleName)"
                message = $pf.Message
            })
        }
    }

    # Build canonical symbol hashes (functions + block-aware __top_level__)
    $fnDefs = $ast.FindAll({
        param($n)
        ($n -is [System.Management.Automation.Language.FunctionDefinitionAst]) -and
        ($n.Parent -eq $ast.BeginBlock -or $n.Parent -eq $ast.ProcessBlock -or $n.Parent -eq $ast.EndBlock)
    }, $false)

    foreach ($fn in $fnDefs) {
        $fnRepr = ConvertTo-CanonicalAstRepresentation -Node $fn
        $fnSha = Get-Sha256Hex -Content $fnRepr
        $entryKey = "${relFile}::$($fn.Name)"
        if ($globalFuncFirstSeen.ContainsKey($fn.Name) -and $globalFuncFirstSeen[$fn.Name] -ne $relFile) {
            $allViolations.Add([ordered]@{
                file    = $relFile
                line    = $fn.Extent.StartLineNumber
                ruleId  = 'DUPLICATE_MODULE_FUNCTION_SYMBOL'
                message = "Duplicate global function '$($fn.Name)' already defined in '$($globalFuncFirstSeen[$fn.Name])'."
            })
        } else {
            $globalFuncFirstSeen[$fn.Name] = $relFile
        }
        $symbolTable[$entryKey] = [ordered]@{
            file     = $relFile
            function = $fn.Name
            sha256   = $fnSha
        }
    }

    # Root-scope (__top_level__) canonical hash WITH explicit block & #Requires identity!
    $rootParts = [System.Collections.Generic.List[string]]::new()
    if ($null -ne $ast.ScriptRequirements) {
        $reqVer = if ($null -ne $ast.ScriptRequirements.RequiredPSVersion) { $ast.ScriptRequirements.RequiredPSVersion.ToString() } else { '' }
        $reqAdmin = $ast.ScriptRequirements.IsElevationRequired
        $reqMods = ($ast.ScriptRequirements.RequiredModules | ForEach-Object { "$($_.Name):$($_.Version)" }) -join ','
        $rootParts.Add("requires:[ver=$reqVer,admin=$reqAdmin,mods=$reqMods]")
    }
    if ($null -ne $ast.Attributes -and $ast.Attributes.Count -gt 0) {
        foreach ($attr in $ast.Attributes) {
            $rootParts.Add("attr:" + (ConvertTo-CanonicalAstRepresentation -Node $attr))
        }
    }
    if ($null -ne $ast.UsingStatements -and $ast.UsingStatements.Count -gt 0) {
        foreach ($us in $ast.UsingStatements) {
            $rootParts.Add("using:" + (ConvertTo-CanonicalAstRepresentation -Node $us))
        }
    }
    if ($null -ne $ast.ParamBlock) {
        $rootParts.Add("param:" + (ConvertTo-CanonicalAstRepresentation -Node $ast.ParamBlock))
    }
    if ($null -ne $ast.DynamicParamBlock) {
        $rootParts.Add("dynamicparam:" + (ConvertTo-CanonicalAstRepresentation -Node $ast.DynamicParamBlock))
    }

    foreach ($blkEntry in @(
        @{ Label = 'begin';   Block = $ast.BeginBlock },
        @{ Label = 'process'; Block = $ast.ProcessBlock },
        @{ Label = 'end';     Block = $ast.EndBlock },
        @{ Label = 'clean';   Block = $ast.CleanBlock }
    )) {
        $blk = $blkEntry.Block
        if ($null -ne $blk) {
            $blkItems = [System.Collections.Generic.List[string]]::new()
            if ($null -ne $blk.Traps -and $blk.Traps.Count -gt 0) {
                foreach ($tr in $blk.Traps) {
                    $blkItems.Add("trap:" + (ConvertTo-CanonicalAstRepresentation -Node $tr))
                }
            }
            foreach ($st in $blk.Statements) {
                if (-not ($st -is [System.Management.Automation.Language.FunctionDefinitionAst]) -and
                    -not ($st -is [System.Management.Automation.Language.TypeDefinitionAst])) {
                    $blkItems.Add((ConvertTo-CanonicalAstRepresentation -Node $st))
                }
            }
            if ($blkItems.Count -gt 0 -or (-not $blk.Unnamed)) {
                $uTag = if ($blk.Unnamed) { 'unnamed' } else { 'explicit' }
                $rootParts.Add("$($blkEntry.Label)[$uTag]:(" + ($blkItems.ToArray() -join ';') + ")")
            }
        }
    }

    if ($rootParts.Count -gt 0) {
        $topRepr = ($rootParts.ToArray() -join '|')
        $topSha = Get-Sha256Hex -Content $topRepr
        $symbolTable["${relFile}::__top_level__"] = [ordered]@{
            file     = $relFile
            function = '__top_level__'
            sha256   = $topSha
        }
    }
}

if ($WriteLockfile -and $LockfilePath) {
    $lockObj = [ordered]@{
        schemaVersion = '2.1.0'
        symbols       = $symbolTable
    }
    $lockJson = ($lockObj | ConvertTo-Json -Depth 8).Replace("`r`n", "`n") + "`n"
    [System.IO.File]::WriteAllBytes($LockfilePath, [System.Text.Encoding]::UTF8.GetBytes($lockJson))
}

if ($VerifyLockfile -and $LockfilePath) {
    if (-not (Test-Path -LiteralPath $LockfilePath)) {
        $allViolations.Add([ordered]@{
            file    = $LockfilePath
            line    = 1
            ruleId  = 'MISSING_AST_LOCKFILE'
            message = "AST lockfile '$LockfilePath' not found."
        })
    } else {
        $expectedLock = Get-Content -LiteralPath $LockfilePath -Raw -Encoding UTF8 | ConvertFrom-Json -AsHashtable
        $expSyms = $expectedLock['symbols']
        foreach ($k in $expSyms.Keys) {
            if (-not $symbolTable.Contains($k)) {
                $allViolations.Add([ordered]@{
                    file    = $expSyms[$k]['file']
                    line    = 1
                    ruleId  = 'MISSING_LOCKED_SYMBOL'
                    message = "Locked symbol '$k' was removed or renamed."
                })
            } elseif ($symbolTable[$k]['sha256'] -ne $expSyms[$k]['sha256']) {
                $allViolations.Add([ordered]@{
                    file    = $symbolTable[$k]['file']
                    line    = 1
                    ruleId  = 'SYMBOL_AST_DRIFT'
                    message = "AST SHA-256 drift on '$k': expected $($expSyms[$k]['sha256']), observed $($symbolTable[$k]['sha256'])."
                })
            }
        }
        foreach ($k in $symbolTable.Keys) {
            if (-not $expSyms.ContainsKey($k)) {
                $allViolations.Add([ordered]@{
                    file    = $symbolTable[$k]['file']
                    line    = 1
                    ruleId  = 'UNREGISTERED_NEW_SYMBOL'
                    message = "New symbol '$k' is absent from AST lockfile."
                })
            }
        }
    }
}

$passed = ($allViolations.Count -eq 0)
$report = [ordered]@{
    passed                 = $passed
    fileCount              = $targetFiles.Count
    psScriptAnalyzerLoaded = $pssaLoaded
    violationCount         = $allViolations.Count
    violations             = $allViolations
    symbols                = $symbolTable
}
Write-Output ($report | ConvertTo-Json -Depth 8)
exit $(if ($passed) { 0 } else { 1 })
