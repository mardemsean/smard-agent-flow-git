Set-StrictMode -Version Latest

# r[verify gov.powershell.hook]
function Test-InvokeTraceabilityGate {
    . "$PSScriptRoot\..\scripts\Invoke-Gate.ps1"
    if (-not (Invoke-TraceabilityGate -ExitCode 0)) {
        throw "Expected zero exit code to pass"
    }
}
