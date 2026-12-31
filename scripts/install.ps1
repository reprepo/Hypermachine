# IsoVM Zero-Admin Portable Installer for Windows 10/11 (x86_64)
# Usage:
#   powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1
# Or portable USB install:
#   powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1 -InstallDir "E:\IsoVM" -Portable
# Optional GitHub release download:
#   powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1 -Repo "USER/isovm"

param(
    [string]$InstallDir = "$env:LOCALAPPDATA\IsoVM",
    [string]$Repo = "",
    [switch]$Portable,
    [switch]$SkipImages,
    [int]$RamMb = 512
)

$ErrorActionPreference = "Stop"

Write-Host "=== IsoVM Zero-Admin Installer (Windows x86_64) ===" -ForegroundColor Cyan
Write-Host "Target directory: $InstallDir"

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $InstallDir "images") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $InstallDir "vms\default\snapshots") | Out-Null

$ExeDest = Join-Path $InstallDir "isovm.exe"
$LocalBuild = Join-Path $PSScriptRoot "..\target\x86_64-pc-windows-gnullvm\release\isovm.exe"
$LocalNative = Join-Path $PSScriptRoot "..\target\release\isovm.exe"
$LocalSibling = Join-Path $PSScriptRoot "..\isovm.exe"

if (Test-Path $LocalSibling) {
    Write-Host "[1/4] Copying bundled isovm.exe..."
    Copy-Item -Force $LocalSibling $ExeDest
} elseif (Test-Path $LocalBuild) {
    Write-Host "[1/4] Copying cross-compiled isovm.exe..."
    Copy-Item -Force $LocalBuild $ExeDest
} elseif (Test-Path $LocalNative) {
    Write-Host "[1/4] Copying native release isovm.exe..."
    Copy-Item -Force $LocalNative $ExeDest
} elseif ($Repo -ne "") {
    Write-Host "[1/4] Downloading latest release from GitHub ($Repo)..."
    $Release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest"
    $Asset = $Release.assets | Where-Object { $_.name -like "*windows*x86_64*.zip" } | Select-Object -First 1
    if (-not $Asset) {
        throw "No Windows x86_64 zip asset found in latest release of $Repo."
    }
    $ZipPath = Join-Path $env:TEMP "isovm-win.zip"
    Invoke-WebRequest -Uri $Asset.browser_download_url -OutFile $ZipPath
    Expand-Archive -Path $ZipPath -DestinationPath $InstallDir -Force
    Remove-Item -Force $ZipPath
} else {
    Write-Host "[1/4] Building isovm.exe from source via Cargo..."
    Push-Location (Join-Path $PSScriptRoot "..")
    try {
        cargo build --release -p isovm-cli
        Copy-Item -Force ".\target\release\isovm.exe" $ExeDest
    } finally {
        Pop-Location
    }
}

# Copy local guest images if already present beside repo
$RepoImages = Join-Path $PSScriptRoot "..\images"
if (-not $SkipImages -and (Test-Path $RepoImages)) {
    Write-Host "[2/4] Copying guest firmware and Linux images..."
    foreach ($f in @("fw_jump.bin", "linux-rv64-Image", "initramfs.cpio.gz")) {
        $src = Join-Path $RepoImages $f
        if (Test-Path $src) {
            Copy-Item -Force $src (Join-Path $InstallDir "images\$f")
        }
    }
} elseif (-not $SkipImages) {
    Write-Host "[2/4] Note: Place fw_jump.bin, linux-rv64-Image, and initramfs.cpio.gz in $(Join-Path $InstallDir 'images')" -ForegroundColor Yellow
    Write-Host "      (or run scripts/fetch-images.sh in WSL/Git Bash, or download the portable ZIP release)."
}

Write-Host "[3/4] Initializing default VM profile (RAM: ${RamMb} MiB)..."
$DefaultVmDir = Join-Path $InstallDir "vms\default"
$VmTomlPath = Join-Path $DefaultVmDir "vm.toml"
if (-not (Test-Path $VmTomlPath)) {
    & $ExeDest init $DefaultVmDir --ram "${RamMb}M"
}

# Create double-click helper launchers
$GuiBat = @"
@echo off
cd /d "%~dp0"
isovm.exe run --config vms\default\vm.toml --firmware images\fw_jump.bin --kernel images\linux-rv64-Image --initrd images\initramfs.cpio.gz --disk vms\default\disk.isodisk %*
pause
"@
Set-Content -Path (Join-Path $InstallDir "Run-IsoVM.bat") -Value $GuiBat -Encoding ASCII

$HeadlessBat = @"
@echo off
cd /d "%~dp0"
isovm.exe run --headless --config vms\default\vm.toml --firmware images\fw_jump.bin --kernel images\linux-rv64-Image --initrd images\initramfs.cpio.gz --disk vms\default\disk.isodisk %*
"@
Set-Content -Path (Join-Path $InstallDir "Run-IsoVM-Headless.bat") -Value $HeadlessBat -Encoding ASCII

if (-not $Portable) {
    Write-Host "[4/4] Adding $InstallDir to current user PATH (no Admin required)..."
    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if ($UserPath -notlike "*$InstallDir*") {
        $NewPath = if ([string]::IsNullOrWhiteSpace($UserPath)) { $InstallDir } else { "$UserPath;$InstallDir" }
        [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
        Write-Host "      Added to User PATH. Re-open terminal to run 'isovm' anywhere."
    } else {
        Write-Host "      Already in User PATH."
    }
} else {
    Write-Host "[4/4] Portable mode enabled — skipped User PATH modification."
}

Write-Host ""
Write-Host "IsoVM installed successfully!" -ForegroundColor Green
Write-Host "  Run GUI:      $(Join-Path $InstallDir 'Run-IsoVM.bat')"
Write-Host "  Run Headless: $(Join-Path $InstallDir 'Run-IsoVM-Headless.bat')"
Write-Host "  Check config: $ExeDest info --ram ${RamMb}M"
