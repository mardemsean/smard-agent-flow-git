Set-StrictMode -Version Latest

# r[impl gov.powershell.hook]
function Invoke-TraceabilityGate {
    param([Parameter(Mandatory)][int]$ExitCode)
    if ($ExitCode -ne 0) {
        throw "Governance gate failed with exit code $ExitCode"
    }
    return $true
}
