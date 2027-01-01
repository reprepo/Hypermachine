# IsoVM (Hypermachine) - Portable Console Emulator Setup Wrapper (Windows PowerShell)
#
# Usage:
#   powershell -ExecutionPolicy Bypass -File .\scripts\setup-emulators.ps1 --check
#   powershell -ExecutionPolicy Bypass -File .\scripts\setup-emulators.ps1 --target all
#   powershell -ExecutionPolicy Bypass -File .\scripts\setup-emulators.ps1 --target web-cores,libretro-cores

$ErrorActionPreference = "Stop"

# Enable TLS 1.2 on Windows PowerShell 5.1
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {}

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$PyScript = Join-Path $ScriptDir "setup-emulators.py"

if (-not (Test-Path $PyScript)) {
    Write-Error "setup-emulators.py not found at $PyScript"
    exit 1
}

$PythonCmd = $null
$PythonPrefixArgs = @()

$Candidates = @(
    @{ Cmd = "py"; Prefix = @("-3") },
    @{ Cmd = "python"; Prefix = @() },
    @{ Cmd = "python3"; Prefix = @() }
)

foreach ($cand in $Candidates) {
    $cmdInfo = Get-Command $cand.Cmd -ErrorAction SilentlyContinue
    if (-not $cmdInfo) {
        continue
    }
    try {
        $verOut = & $cand.Cmd @($cand.Prefix) --version 2>&1
        if ($LASTEXITCODE -eq 0 -and ($verOut -join " ") -match "Python\s+3\.") {
            $PythonCmd = $cand.Cmd
            $PythonPrefixArgs = $cand.Prefix
            break
        }
    } catch {
        continue
    }
}

if (-not $PythonCmd) {
    Write-Error "Python 3.8+ is required to run setup-emulators.py. Install Python 3 from https://www.python.org/downloads/ or Microsoft Store."
    exit 1
}

& $PythonCmd @PythonPrefixArgs $PyScript @args
exit $LASTEXITCODE
