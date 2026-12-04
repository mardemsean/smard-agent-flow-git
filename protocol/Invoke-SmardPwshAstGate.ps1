#Requires -Version 7.2
<#
.SYNOPSIS
    Remediated PowerShell 7 AST & Block-Identity Deterministic Gate (protocol/Invoke-SmardPwshAstGate.ps1).
.DESCRIPTION
    Fixes C05 + PR #7 Blockers A3 & A4:
    1. Enforces PositionalBinding = $false and adds -TargetListJson (supporting string paths or
       {stagedPath, logicalPath} entries) and emits analyzedFiles in output JSON so multi-file
       invocations never lose targets to positional parameter binding or NTFS staging overwrites.
    2. Canonicalizes TypeDefinitionAst (classes, enums, interfaces), FunctionMemberAst (methods,
       constructors, base() calls, modifiers, return types), PropertyMemberAst (fields, enum values,
       initializers), AttributeAst / NamedAttributeArgumentAst, SwitchStatementAst, ForEachStatementAst,
       FileRedirectionAst / MergingRedirectionAst, UsingStatementAst, nested FunctionDefinitionAst
       across all blocks (begin, process, end, clean, dynamicparam, nested scopes), and full
       ScriptRequirements / ModuleSpecification bounds (ModuleVersion, MaximumVersion, RequiredVersion,
       Guid, RequiredPSEditions, RequiredAssemblies, RequiredApplicationId).
    3. Uses collision-proof case-sensitive OrderedDictionary symbol keys:
       '<relFile>::fn::<name>#<ordinal>', '<relFile>::type::<name>#<ordinal>', and
       '<relFile>::<script_top_level>', eliminating '__top_level__' collisions and same-file
       redeclaration hash overwrites.
    4. Detects and rejects NTFS/Unicode casefold file collisions ('Item.ps1' vs 'item.ps1') fail-closed,
       and validates .psd1 manifests via $ast.GetScriptBlock().CheckRestrictedLanguage(...).
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [string[]]$TargetPaths = @(),
    [string]$TargetListJson = '',
    [string]$BaseDir = '',
    [string]$LockfilePath = '',
    [switch]$WriteLockfile,
    [switch]$VerifyLockfile,
    [switch]$SkipPSScriptAnalyzer
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-Sha256Hex {
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Content)
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Content)
    return [System.BitConverter]::ToString(
        [System.Security.Cryptography.SHA256]::HashData($bytes)
    ).Replace('-', '').ToLowerInvariant()
}

function ConvertTo-NtfsCasefoldKey {
    param([Parameter(Mandatory)][string]$PathText)
    $s = $PathText.Replace('\', '/')
    $s = $s.Replace([string][char]0x03A3, [string][char]0x03C3).Replace([string][char]0x03C2, [string][char]0x03C3)
    $s = $s.Replace([string][char]0x0130, 'i').Replace([string][char]0xA7CE, 'g').Replace([string][char]0xA7D2, 'r').Replace([string][char]0xA7D4, 's')
    $s = $s.ToLowerInvariant()
    $s = $s.Replace([string][char]0x017F, 's')
    $s = $s.Replace([string][char]0xFB00, 'ff').Replace([string][char]0xFB01, 'fi').Replace([string][char]0xFB02, 'fl').Replace([string][char]0xFB03, 'ffi').Replace([string][char]0xFB04, 'ffl')
    return $s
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

    if ($Node -is [System.Management.Automation.Language.StatementBlockAst]) {
        $blkParts = [System.Collections.Generic.List[string]]::new()
        if ($null -ne $Node.Traps -and $Node.Traps.Count -gt 0) {
            foreach ($tr in $Node.Traps) { $blkParts.Add("trap:" + (ConvertTo-CanonicalAstRepresentation -Node $tr)) }
        }
        foreach ($st in $Node.Statements) {
            $blkParts.Add((ConvertTo-CanonicalAstRepresentation -Node $st))
        }
        return "StmtBlock(" + ($blkParts.ToArray() -join ';') + ")"
    }

    if ($Node -is [System.Management.Automation.Language.TypeDefinitionAst]) {
        $kindTag = "class=$($Node.IsClass),enum=$($Node.IsEnum),iface=$($Node.IsInterface),attrs=$($Node.TypeAttributes)"
        $tAttrs = if ($null -ne $Node.Attributes -and $Node.Attributes.Count -gt 0) {
            ($Node.Attributes | ForEach-Object { ConvertTo-CanonicalAstRepresentation -Node $_ }) -join ','
        } else { '' }
        $bases = if ($null -ne $Node.BaseTypes -and $Node.BaseTypes.Count -gt 0) {
            ($Node.BaseTypes | ForEach-Object { ConvertTo-CanonicalAstRepresentation -Node $_ }) -join ','
        } else { '' }
        $members = if ($null -ne $Node.Members -and $Node.Members.Count -gt 0) {
            ($Node.Members | ForEach-Object { ConvertTo-CanonicalAstRepresentation -Node $_ }) -join ';'
        } else { '' }
        return "TypeDef[name=$($Node.Name),$kindTag,attr=($tAttrs),base=($bases)]{${members}}"
    }

    if ($Node -is [System.Management.Automation.Language.FunctionMemberAst]) {
        $mFlags = "ctor=$($Node.IsConstructor),static=$($Node.IsStatic),hidden=$($Node.IsHidden),pub=$($Node.IsPublic),priv=$($Node.IsPrivate),mattrs=$($Node.MethodAttributes)"
        $mAttrs = if ($null -ne $Node.Attributes -and $Node.Attributes.Count -gt 0) {
            ($Node.Attributes | ForEach-Object { ConvertTo-CanonicalAstRepresentation -Node $_ }) -join ','
        } else { '' }
        $retType = if ($null -ne $Node.ReturnType) { ConvertTo-CanonicalAstRepresentation -Node $Node.ReturnType } else { 'void' }
        $prms = if ($null -ne $Node.Parameters -and $Node.Parameters.Count -gt 0) {
            ($Node.Parameters | ForEach-Object { ConvertTo-CanonicalAstRepresentation -Node $_ }) -join ','
        } else { '' }
        $bodyRepr = if ($null -ne $Node.Body) { ConvertTo-CanonicalAstRepresentation -Node $Node.Body } else { '' }
        return "Method[name=$($Node.Name),$mFlags,attr=($mAttrs),ret=$retType](${prms})->$bodyRepr"
    }

    if ($Node -is [System.Management.Automation.Language.PropertyMemberAst]) {
        $pFlags = "static=$($Node.IsStatic),hidden=$($Node.IsHidden),pub=$($Node.IsPublic),priv=$($Node.IsPrivate),pattrs=$($Node.PropertyAttributes)"
        $pAttrs = if ($null -ne $Node.Attributes -and $Node.Attributes.Count -gt 0) {
            ($Node.Attributes | ForEach-Object { ConvertTo-CanonicalAstRepresentation -Node $_ }) -join ','
        } else { '' }
        $pType = if ($null -ne $Node.PropertyType) { ConvertTo-CanonicalAstRepresentation -Node $Node.PropertyType } else { 'untyped' }
        $initRepr = if ($null -ne $Node.InitialValue) { ConvertTo-CanonicalAstRepresentation -Node $Node.InitialValue } else { '<none>' }
        return "Prop[name=$($Node.Name),$pFlags,attr=($pAttrs),type=$pType]=$initRepr"
    }

    if ($Node -is [System.Management.Automation.Language.FunctionDefinitionAst]) {
        $hdr = "Func[filter=$($Node.IsFilter),wf=$($Node.IsWorkflow),name=$($Node.Name)]"
        $prms = if ($null -ne $Node.Parameters) {
            ($Node.Parameters | ForEach-Object { ConvertTo-CanonicalAstRepresentation -Node $_ }) -join ','
        } else { '' }
        return "${hdr}(${prms})->" + (ConvertTo-CanonicalAstRepresentation -Node $Node.Body)
    }

    if ($Node -is [System.Management.Automation.Language.AttributeAst]) {
        $posArgs = if ($null -ne $Node.PositionalArguments -and $Node.PositionalArguments.Count -gt 0) {
            ($Node.PositionalArguments | ForEach-Object { ConvertTo-CanonicalAstRepresentation -Node $_ }) -join ','
        } else { '' }
        $namedArgs = if ($null -ne $Node.NamedArguments -and $Node.NamedArguments.Count -gt 0) {
            ($Node.NamedArguments | ForEach-Object { ConvertTo-CanonicalAstRepresentation -Node $_ }) -join ','
        } else { '' }
        return "Attr[type=$($Node.TypeName.FullName),pos=($posArgs),named=($namedArgs)]"
    }

    if ($Node -is [System.Management.Automation.Language.NamedAttributeArgumentAst]) {
        $argVal = if ($Node.ExpressionOmitted -or $null -eq $Node.Argument) {
            '<omitted>'
        } else {
            ConvertTo-CanonicalAstRepresentation -Node $Node.Argument
        }
        return "NamedAttrArg[name=$($Node.ArgumentName.ToLowerInvariant()),omitted=$($Node.ExpressionOmitted),val=$argVal]"
    }

    if ($Node -is [System.Management.Automation.Language.ParameterAst]) {
        $pAttrs = if ($null -ne $Node.Attributes -and $Node.Attributes.Count -gt 0) {
            ($Node.Attributes | ForEach-Object { ConvertTo-CanonicalAstRepresentation -Node $_ }) -join ','
        } else { '' }
        $pName = ConvertTo-CanonicalAstRepresentation -Node $Node.Name
        $pDef = if ($null -ne $Node.DefaultValue) { ConvertTo-CanonicalAstRepresentation -Node $Node.DefaultValue } else { '<no_default>' }
        return "Param[attr=($pAttrs),name=$pName,default=$pDef]"
    }

    if ($Node -is [System.Management.Automation.Language.CommandParameterAst]) {
        $argRepr = if ($null -ne $Node.Argument) { ConvertTo-CanonicalAstRepresentation -Node $Node.Argument } else { '<switch>' }
        return "CmdParam[name=$($Node.ParameterName.ToLowerInvariant()),arg=$argRepr]"
    }

    if ($Node -is [System.Management.Automation.Language.CommandAst]) {
        $els = if ($null -ne $Node.CommandElements -and $Node.CommandElements.Count -gt 0) {
            ($Node.CommandElements | ForEach-Object { ConvertTo-CanonicalAstRepresentation -Node $_ }) -join ','
        } else { '' }
        $redirs = if ($null -ne $Node.Redirections -and $Node.Redirections.Count -gt 0) {
            ($Node.Redirections | ForEach-Object { ConvertTo-CanonicalAstRepresentation -Node $_ }) -join ','
        } else { '' }
        return "Cmd[op=$($Node.InvocationOperator),els=($els),redirs=($redirs)]"
    }

    if ($Node -is [System.Management.Automation.Language.FileRedirectionAst]) {
        $loc = ConvertTo-CanonicalAstRepresentation -Node $Node.Location
        return "FileRedir[stream=$($Node.FromStream),append=$($Node.Append),loc=$loc]"
    }

    if ($Node -is [System.Management.Automation.Language.MergingRedirectionAst]) {
        return "MergeRedir[from=$($Node.FromStream),to=$($Node.ToStream)]"
    }

    if ($Node -is [System.Management.Automation.Language.SwitchStatementAst]) {
        $cond = ConvertTo-CanonicalAstRepresentation -Node $Node.Condition
        $clauses = [System.Collections.Generic.List[string]]::new()
        foreach ($cl in $Node.Clauses) {
            $cPat = ConvertTo-CanonicalAstRepresentation -Node $cl.Item1
            $cBlk = ConvertTo-CanonicalAstRepresentation -Node $cl.Item2
            $clauses.Add("${cPat}=>${cBlk}")
        }
        $defRepr = if ($null -ne $Node.Default) { ConvertTo-CanonicalAstRepresentation -Node $Node.Default } else { '<none>' }
        return "Switch[label=$($Node.Label),flags=$($Node.Flags),cond=$cond,clauses=(" + ($clauses.ToArray() -join '|') + "),default=$defRepr]"
    }

    if ($Node -is [System.Management.Automation.Language.ForEachStatementAst]) {
        $vRepr = ConvertTo-CanonicalAstRepresentation -Node $Node.Variable
        $cRepr = ConvertTo-CanonicalAstRepresentation -Node $Node.Condition
        $bRepr = ConvertTo-CanonicalAstRepresentation -Node $Node.Body
        $thr = if ($null -ne $Node.ThrottleLimit) { ConvertTo-CanonicalAstRepresentation -Node $Node.ThrottleLimit } else { '<none>' }
        return "ForEach[label=$($Node.Label),flags=$($Node.Flags),throttle=$thr,var=$vRepr,in=$cRepr,body=$bRepr]"
    }

    if ($Node -is [System.Management.Automation.Language.UsingStatementAst]) {
        $nm = if ($null -ne $Node.Name) { ConvertTo-CanonicalAstRepresentation -Node $Node.Name } else { '' }
        $al = if ($null -ne $Node.Alias) { ConvertTo-CanonicalAstRepresentation -Node $Node.Alias } else { '' }
        $ms = if ($null -ne $Node.ModuleSpecification) { ConvertTo-CanonicalAstRepresentation -Node $Node.ModuleSpecification } else { '' }
        return "Using[kind=$($Node.UsingStatementKind),name=$nm,alias=$al,mod=$ms]"
    }

    if ($Node -is [System.Management.Automation.Language.TypeConstraintAst]) {
        return "TypeConstraint[$($Node.TypeName.FullName)]"
    }

    if ($Node -is [System.Management.Automation.Language.TypeExpressionAst]) {
        return "TypeExpr[$($Node.TypeName.FullName)]"
    }

    if ($Node -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
        $normVal = $Node.Value.Replace("`r`n", "`n").Replace("`r", "`n")
        return "Str[$($Node.StringConstantType):$normVal]"
    }

    if ($Node -is [System.Management.Automation.Language.ConstantExpressionAst]) {
        $tName = if ($null -ne $Node.Value) { $Node.Value.GetType().FullName } else { 'null' }
        return "Const[${tName}:$($Node.Value)]"
    }

    if ($Node -is [System.Management.Automation.Language.VariableExpressionAst]) {
        return "Var[splat=$($Node.Splatted):$($Node.VariablePath.UserPath.ToLowerInvariant())]"
    }

    if ($Node -is [System.Management.Automation.Language.UnaryExpressionAst]) {
        $ch = ConvertTo-CanonicalAstRepresentation -Node $Node.Child
        return "Unary[$($Node.TokenKind)]($ch)"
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

    if ($Node -is [System.Management.Automation.Language.BaseCtorInvokeMemberExpressionAst]) {
        $argsRepr = if ($null -ne $Node.Arguments -and $Node.Arguments.Count -gt 0) {
            ($Node.Arguments | ForEach-Object { ConvertTo-CanonicalAstRepresentation -Node $_ }) -join ','
        } else { '' }
        return "BaseCtorInvoke(${argsRepr})"
    }

    if ($Node -is [System.Management.Automation.Language.InvokeMemberExpressionAst]) {
        $exprRepr = ConvertTo-CanonicalAstRepresentation -Node $Node.Expression
        $memRepr = ConvertTo-CanonicalAstRepresentation -Node $Node.Member
        $argsRepr = if ($null -ne $Node.Arguments -and $Node.Arguments.Count -gt 0) {
            ($Node.Arguments | ForEach-Object { ConvertTo-CanonicalAstRepresentation -Node $_ }) -join ','
        } else { '' }
        return "InvokeMember[static=$($Node.Static),nullCond=$($Node.NullConditional)]($exprRepr,$memRepr,[${argsRepr}])"
    }

    if ($Node -is [System.Management.Automation.Language.MemberExpressionAst]) {
        $exprRepr = ConvertTo-CanonicalAstRepresentation -Node $Node.Expression
        $memRepr = ConvertTo-CanonicalAstRepresentation -Node $Node.Member
        return "Member[static=$($Node.Static),nullCond=$($Node.NullConditional)]($exprRepr,$memRepr)"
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

# Collect target entries preserving exact ordinal input paths & optional explicit logical paths
$targetEntries = [System.Collections.Generic.List[object]]::new()
$seenOrdinalKey = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)

function Add-TargetInputItem {
    param(
        [Parameter(Mandatory)][string]$RawPath,
        [string]$ExplicitLogicalPath = ''
    )
    if (-not (Test-Path -LiteralPath $RawPath)) {
        $allViolations.Add([ordered]@{
            file    = $(if ($ExplicitLogicalPath) { $ExplicitLogicalPath } else { $RawPath })
            line    = 1
            ruleId  = 'TARGET_PATH_NOT_FOUND'
            message = "Target path '$RawPath' does not exist."
        })
        return
    }
    $resolvedInputFull = [System.IO.Path]::GetFullPath($RawPath)
    $item = Get-Item -LiteralPath $RawPath -Force
    if ($item.PSIsContainer) {
        $children = Get-ChildItem -LiteralPath $item.FullName -Recurse -File -Force |
            Where-Object { $_.Extension.ToLowerInvariant() -in @('.ps1', '.psm1', '.psd1') } |
            Sort-Object -Property FullName -CaseSensitive
        foreach ($ch in $children) {
            $dedupKey = "$($ch.FullName)|"
            if ($seenOrdinalKey.Add($dedupKey)) {
                $targetEntries.Add([pscustomobject]@{
                    PhysicalFile        = [System.IO.FileInfo]$ch
                    InputFullPath       = $ch.FullName
                    ExplicitLogicalPath = ''
                })
            }
        }
    } else {
        if ($item.Extension.ToLowerInvariant() -in @('.ps1', '.psm1', '.psd1')) {
            $dedupKey = "${resolvedInputFull}|${ExplicitLogicalPath}"
            if ($seenOrdinalKey.Add($dedupKey)) {
                $targetEntries.Add([pscustomobject]@{
                    PhysicalFile        = [System.IO.FileInfo]$item
                    InputFullPath       = $resolvedInputFull
                    ExplicitLogicalPath = $ExplicitLogicalPath
                })
            }
        }
    }
}

foreach ($rawTarget in $TargetPaths) {
    if (-not [string]::IsNullOrWhiteSpace($rawTarget)) {
        Add-TargetInputItem -RawPath $rawTarget
    }
}

if (-not [string]::IsNullOrWhiteSpace($TargetListJson)) {
    if (-not (Test-Path -LiteralPath $TargetListJson)) {
        $allViolations.Add([ordered]@{
            file    = $TargetListJson
            line    = 1
            ruleId  = 'TARGET_LIST_JSON_NOT_FOUND'
            message = "Target list JSON file '$TargetListJson' does not exist."
        })
    } else {
        try {
            $rawJsonText = Get-Content -LiteralPath $TargetListJson -Raw -Encoding UTF8
            $parsedTargets = ConvertFrom-Json -InputObject $rawJsonText -NoEnumerate -ErrorAction Stop
            if (-not ($parsedTargets -is [System.Collections.IList])) {
                $allViolations.Add([ordered]@{
                    file    = $TargetListJson
                    line    = 1
                    ruleId  = 'INVALID_TARGET_LIST_JSON'
                    message = 'TargetListJson root value must be a JSON array.'
                })
            } else {
                foreach ($entry in $parsedTargets) {
                    if ($entry -is [string]) {
                        Add-TargetInputItem -RawPath $entry
                    } elseif ($null -ne $entry -and $null -ne $entry.PSObject.Properties['stagedPath']) {
                        $sPath = [string]$entry.stagedPath
                        $lPath = if ($null -ne $entry.PSObject.Properties['logicalPath']) { [string]$entry.logicalPath } else { '' }
                        Add-TargetInputItem -RawPath $sPath -ExplicitLogicalPath $lPath
                    } else {
                        $allViolations.Add([ordered]@{
                            file    = $TargetListJson
                            line    = 1
                            ruleId  = 'INVALID_TARGET_LIST_ENTRY'
                            message = 'Each TargetListJson element must be a path string or {stagedPath, logicalPath} object.'
                        })
                    }
                }
            }
        } catch {
            $allViolations.Add([ordered]@{
                file    = $TargetListJson
                line    = 1
                ruleId  = 'INVALID_TARGET_LIST_JSON'
                message = "Failed to parse TargetListJson: $($_.Exception.Message)"
            })
        }
    }
}

if ($targetEntries.Count -eq 0) {
    $allViolations.Add([ordered]@{
        file    = '<targets>'
        line    = 1
        ruleId  = 'NO_TARGET_FILES_FOUND'
        message = 'Zero PowerShell (.ps1, .psm1, .psd1) files matched TargetPaths / TargetListJson.'
    })
}

$effectiveBase = if ($BaseDir -and (Test-Path -LiteralPath $BaseDir)) {
    (Resolve-Path -LiteralPath $BaseDir).Path.TrimEnd('\', '/')
} elseif ($targetEntries.Count -gt 0) {
    [System.IO.Path]::GetDirectoryName($targetEntries[0].InputFullPath).TrimEnd('\', '/')
} else {
    (Get-Location).Path.TrimEnd('\', '/')
}

$symbolTable = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
$globalFuncFirstSeen = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$seenCasefoldFiles = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::Ordinal)
$analyzedFiles = [System.Collections.Generic.List[string]]::new()

foreach ($tEntry in $targetEntries) {
    $fileInfo = $tEntry.PhysicalFile
    $fullPath = $fileInfo.FullName
    $inputPath = $tEntry.InputFullPath
    $relFile = if (-not [string]::IsNullOrWhiteSpace($tEntry.ExplicitLogicalPath)) {
        $tEntry.ExplicitLogicalPath.Replace('\', '/').TrimStart('/')
    } elseif ($inputPath.StartsWith($effectiveBase, [System.StringComparison]::OrdinalIgnoreCase) -and
              $inputPath.Length -gt $effectiveBase.Length) {
        $inputPath.Substring($effectiveBase.Length).TrimStart('\', '/').Replace('\', '/')
    } else {
        [System.IO.Path]::GetFileName($inputPath)
    }

    $analyzedFiles.Add($relFile)

    # Reject NTFS/Unicode casefold file collisions (e.g., Item.ps1 vs item.ps1) fail-closed
    $foldedRel = ConvertTo-NtfsCasefoldKey -PathText $relFile
    if ($seenCasefoldFiles.ContainsKey($foldedRel)) {
        $prevRel = $seenCasefoldFiles[$foldedRel]
        $allViolations.Add([ordered]@{
            file    = $relFile
            line    = 1
            ruleId  = 'CASEFOLD_FILE_COLLISION'
            message = "Case-colliding or duplicate PowerShell file '$relFile' collides with '$prevRel' under NTFS casefolding."
        })
    } else {
        $seenCasefoldFiles[$foldedRel] = $relFile
    }

    $rawBytes = [System.IO.File]::ReadAllBytes($fullPath)
    if (($rawBytes.Length -ge 4 -and $rawBytes[0] -eq 0xFF -and $rawBytes[1] -eq 0xFE -and $rawBytes[2] -eq 0x00 -and $rawBytes[3] -eq 0x00) -or
        ($rawBytes.Length -ge 4 -and $rawBytes[0] -eq 0x00 -and $rawBytes[1] -eq 0x00 -and $rawBytes[2] -eq 0xFE -and $rawBytes[3] -eq 0xFF) -or
        ($rawBytes.Length -ge 2 -and $rawBytes[0] -eq 0xFF -and $rawBytes[1] -eq 0xFE) -or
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

    # Enforce restricted data language on .psd1 module manifests (via ScriptBlock.CheckRestrictedLanguage)
    if ($relFile.EndsWith('.psd1', [System.StringComparison]::OrdinalIgnoreCase)) {
        try {
            $ast.GetScriptBlock().CheckRestrictedLanguage([string[]]@(), [string[]]@(), $true)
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

    # 1. Canonical function symbols across ALL blocks & nested scopes (excluding class method wrappers)
    $fnDefs = $ast.FindAll({
        param($n)
        ($n -is [System.Management.Automation.Language.FunctionDefinitionAst]) -and
        -not ($n.Parent -is [System.Management.Automation.Language.FunctionMemberAst])
    }, $true)

    $fnOrdCounters = [System.Collections.Generic.Dictionary[string, int]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $fnNodeStubMap = [System.Collections.Generic.Dictionary[object, string]]::new([System.Collections.Generic.ReferenceEqualityComparer]::Instance)

    foreach ($fn in $fnDefs) {
        $fnOrd = if ($fnOrdCounters.ContainsKey($fn.Name)) { $fnOrdCounters[$fn.Name] } else { 0 }
        $fnOrdCounters[$fn.Name] = $fnOrd + 1

        $fnRepr = ConvertTo-CanonicalAstRepresentation -Node $fn
        $fnSha = Get-Sha256Hex -Content $fnRepr
        $fnStub = "fn::$($fn.Name)#${fnOrd}"
        $entryKey = "${relFile}::${fnStub}"
        $fnNodeStubMap[$fn] = $fnStub

        $isRootBlockFn = (
            $fn.Parent -eq $ast.BeginBlock -or
            $fn.Parent -eq $ast.ProcessBlock -or
            $fn.Parent -eq $ast.EndBlock -or
            $fn.Parent -eq $ast.CleanBlock
        )
        if ($isRootBlockFn) {
            if ($globalFuncFirstSeen.ContainsKey($fn.Name) -and $globalFuncFirstSeen[$fn.Name] -cne $relFile) {
                $allViolations.Add([ordered]@{
                    file    = $relFile
                    line    = $fn.Extent.StartLineNumber
                    ruleId  = 'DUPLICATE_MODULE_FUNCTION_SYMBOL'
                    message = "Duplicate global function '$($fn.Name)' already defined in '$($globalFuncFirstSeen[$fn.Name])'."
                })
            } elseif (-not $globalFuncFirstSeen.ContainsKey($fn.Name)) {
                $globalFuncFirstSeen[$fn.Name] = $relFile
            }
        }

        $symbolTable[$entryKey] = [ordered]@{
            file     = $relFile
            kind     = 'function'
            symbol   = $fn.Name
            ordinal  = $fnOrd
            sha256   = $fnSha
        }
    }

    # 2. Canonical TypeDefinitionAst symbols (classes, enums, interfaces + all members)
    $typeDefs = $ast.FindAll({
        param($n)
        $n -is [System.Management.Automation.Language.TypeDefinitionAst]
    }, $true)

    $typeOrdCounters = [System.Collections.Generic.Dictionary[string, int]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $typeNodeStubMap = [System.Collections.Generic.Dictionary[object, string]]::new([System.Collections.Generic.ReferenceEqualityComparer]::Instance)

    foreach ($td in $typeDefs) {
        $tdOrd = if ($typeOrdCounters.ContainsKey($td.Name)) { $typeOrdCounters[$td.Name] } else { 0 }
        $typeOrdCounters[$td.Name] = $tdOrd + 1

        $tdRepr = ConvertTo-CanonicalAstRepresentation -Node $td
        $tdSha = Get-Sha256Hex -Content $tdRepr
        $tdStub = "type::$($td.Name)#${tdOrd}"
        $typeKey = "${relFile}::${tdStub}"
        $typeNodeStubMap[$td] = $tdStub

        $symbolTable[$typeKey] = [ordered]@{
            file     = $relFile
            kind     = 'type'
            symbol   = $td.Name
            ordinal  = $tdOrd
            sha256   = $tdSha
        }
    }

    # 3. Root-scope (<script_top_level>) canonical hash with full ScriptRequirements & block-position stubs
    $rootParts = [System.Collections.Generic.List[string]]::new()
    if ($null -ne $ast.ScriptRequirements) {
        $sr = $ast.ScriptRequirements
        $reqVer = if ($null -ne $sr.RequiredPSVersion) { $sr.RequiredPSVersion.ToString() } else { '' }
        $reqAdmin = $sr.IsElevationRequired
        $reqAppId = if ($null -ne $sr.RequiredApplicationId) { $sr.RequiredApplicationId } else { '' }
        $reqEds = if ($null -ne $sr.RequiredPSEditions -and $sr.RequiredPSEditions.Count -gt 0) {
            ($sr.RequiredPSEditions -join ',')
        } else { '' }
        $reqAsm = if ($null -ne $sr.RequiredAssemblies -and $sr.RequiredAssemblies.Count -gt 0) {
            ($sr.RequiredAssemblies -join ',')
        } else { '' }
        $reqMods = if ($null -ne $sr.RequiredModules -and $sr.RequiredModules.Count -gt 0) {
            ($sr.RequiredModules | ForEach-Object {
                $mMin = if ($null -ne $_.Version) { $_.Version.ToString() } else { '' }
                $mMax = if ($null -ne $_.MaximumVersion) { $_.MaximumVersion.ToString() } else { '' }
                $mReq = if ($null -ne $_.RequiredVersion) { $_.RequiredVersion.ToString() } else { '' }
                $mGuid = if ($null -ne $_.Guid) { $_.Guid.ToString() } else { '' }
                "name=$($_.Name);min=$mMin;max=$mMax;req=$mReq;guid=$mGuid"
            }) -join '|'
        } else { '' }
        $rootParts.Add("requires:[ver=$reqVer,admin=$reqAdmin,app=$reqAppId,editions=($reqEds),asm=($reqAsm),mods=($reqMods)]")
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
                if ($st -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $fnNodeStubMap.ContainsKey($st)) {
                    $blkItems.Add("decl:" + $fnNodeStubMap[$st])
                } elseif ($st -is [System.Management.Automation.Language.TypeDefinitionAst] -and $typeNodeStubMap.ContainsKey($st)) {
                    $blkItems.Add("decl:" + $typeNodeStubMap[$st])
                } else {
                    $blkItems.Add((ConvertTo-CanonicalAstRepresentation -Node $st))
                }
            }
            if ($blkItems.Count -gt 0 -or (-not $blk.Unnamed)) {
                $uTag = if ($blk.Unnamed) { 'unnamed' } else { 'explicit' }
                $rootParts.Add("$($blkEntry.Label)[$uTag]:(" + ($blkItems.ToArray() -join ';') + ")")
            }
        }
    }

    $topRepr = ($rootParts.ToArray() -join '|')
    $topSha = Get-Sha256Hex -Content $topRepr
    $symbolTable["${relFile}::<script_top_level>"] = [ordered]@{
        file     = $relFile
        kind     = 'script_top_level'
        symbol   = '<script_top_level>'
        ordinal  = 0
        sha256   = $topSha
    }
}

if ($WriteLockfile -and $LockfilePath) {
    $lockObj = [ordered]@{
        schemaVersion = '2.2.0'
        symbols       = $symbolTable
    }
    $lockJson = ($lockObj | ConvertTo-Json -Depth 10).Replace("`r`n", "`n") + "`n"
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
        try {
            $rawLock = Get-Content -LiteralPath $LockfilePath -Raw -Encoding UTF8
            $expectedLock = ConvertFrom-Json -InputObject $rawLock -ErrorAction Stop
            $expSymsObj = $expectedLock.symbols
            if ($null -eq $expSymsObj) {
                throw "Missing 'symbols' property in AST lockfile."
            }
            $expKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
            foreach ($prop in $expSymsObj.PSObject.Properties) {
                $k = $prop.Name
                $null = $expKeys.Add($k)
                $expEntry = $prop.Value
                $expFile = [string]$expEntry.file
                $expSha = [string]$expEntry.sha256
                if (-not $symbolTable.Contains($k)) {
                    $allViolations.Add([ordered]@{
                        file    = $expFile
                        line    = 1
                        ruleId  = 'MISSING_LOCKED_SYMBOL'
                        message = "Locked symbol '$k' was removed or renamed."
                    })
                } elseif ([string]$symbolTable[$k]['sha256'] -cne $expSha) {
                    $allViolations.Add([ordered]@{
                        file    = [string]$symbolTable[$k]['file']
                        line    = 1
                        ruleId  = 'SYMBOL_AST_DRIFT'
                        message = "AST SHA-256 drift on '$k': expected $expSha, observed $($symbolTable[$k]['sha256'])."
                    })
                }
            }
            foreach ($k in $symbolTable.Keys) {
                if (-not $expKeys.Contains([string]$k)) {
                    $allViolations.Add([ordered]@{
                        file    = [string]$symbolTable[$k]['file']
                        line    = 1
                        ruleId  = 'UNREGISTERED_NEW_SYMBOL'
                        message = "New symbol '$k' is absent from AST lockfile."
                    })
                }
            }
        } catch {
            $allViolations.Add([ordered]@{
                file    = $LockfilePath
                line    = 1
                ruleId  = 'CORRUPT_AST_LOCKFILE'
                message = "Failed to parse AST lockfile '$LockfilePath': $($_.Exception.Message)"
            })
        }
    }
}

$passed = ($allViolations.Count -eq 0)
$report = [ordered]@{
    passed                 = $passed
    fileCount              = $analyzedFiles.Count
    analyzedFiles          = $analyzedFiles.ToArray()
    psScriptAnalyzerLoaded = $pssaLoaded
    violationCount         = $allViolations.Count
    violations             = $allViolations
    symbols                = $symbolTable
}
Write-Output ($report | ConvertTo-Json -Depth 10)
exit $(if ($passed) { 0 } else { 1 })
