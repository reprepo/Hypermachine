<#
.SYNOPSIS
    Stage, compile (Inno Setup 6), and optionally Authenticode-sign the IsoVM Windows Setup installer.

.DESCRIPTION
    Builds (unless -SkipBuild) the native Windows isovm.exe and non-exe Web/Python bundles,
    stages the unified installation tree into dist\installer-stage\, compiles installer\isovm.iss
    using ISCC.exe into dist\IsoVM-Setup-x86_64.exe, and optionally signs both binaries with signtool.exe.

.EXAMPLE
    .\scripts\build-installer.ps1
    .\scripts\build-installer.ps1 -SkipBuild -StageOnly
    .\scripts\build-installer.ps1 -SignPfx C:\certs\codesign.pfx -SignPassword "secret"
#>

[CmdletBinding()]
param(
    [string]$Version = "",
    [switch]$SkipBuild,
    [string]$IsccPath = "",
    [switch]$StageOnly,
    [string]$SignPfx = "",
    [string]$SignPassword = "",
    [string]$TimestampUrl = "http://timestamp.digicert.com"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = (Resolve-Path (Join-Path $ScriptDir "..")).Path

function Get-CargoVersion {
    param([string]$CargoTomlPath)
    $inSection = $false
    foreach ($line in Get-Content -Path $CargoTomlPath) {
        if ($line -match '^\s*\[workspace\.package\]\s*$') {
            $inSection = $true
            continue
        }
        if ($line -match '^\s*\[') {
            $inSection = $false
            continue
        }
        if ($inSection -and $line -match '^\s*version\s*=\s*"([^"]+)"') {
            return $Matches[1]
        }
    }
    throw "Could not determine [workspace.package] version from $CargoTomlPath"
}

function Find-Python {
    foreach ($cmd in @("python", "python3", "py")) {
        $found = Get-Command $cmd -ErrorAction SilentlyContinue
        if ($found) {
            return $found.Source
        }
    }
    return $null
}

function Find-SignTool {
    $cmd = Get-Command "signtool.exe" -ErrorAction SilentlyContinue
    if ($cmd) {
        return $cmd.Source
    }
    $kitsRoot = Join-Path ${env:ProgramFiles(x86)} "Windows Kits\10\bin"
    if (Test-Path $kitsRoot) {
        $candidates = Get-ChildItem -Path $kitsRoot -Filter "signtool.exe" -Recurse -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match '\\x64\\signtool\.exe$' } |
            Sort-Object FullName -Descending
        if ($candidates) {
            return $candidates[0].FullName
        }
    }
    throw "signtool.exe not found in PATH or Windows 10/11 SDK. Install the Windows SDK or omit -SignPfx."
}

function Invoke-CodeSign {
    param(
        [string]$FilePath,
        [string]$PfxPath,
        [string]$Password,
        [string]$TsaUrl
    )
    $signTool = Find-SignTool
    $argsList = @(
        "sign",
        "/fd", "SHA256",
        "/f", $PfxPath,
        "/d", "IsoVM Portable Virtual Machine",
        "/du", "https://github.com/reprepo/Hypermachine"
    )
    if ($Password) {
        $argsList += @("/p", $Password)
    }
    if ($TsaUrl) {
        $argsList += @("/tr", $TsaUrl, "/td", "SHA256")
    }
    $argsList += $FilePath

    Write-Host "      Signing $FilePath ..."
    & $signTool @argsList
    if ($LASTEXITCODE -ne 0) {
        throw "signtool.exe failed with exit code $LASTEXITCODE while signing $FilePath"
    }
}

function Find-Iscc {
    param([string]$ExplicitPath)

    if ($ExplicitPath) {
        if (Test-Path $ExplicitPath) {
            return (Resolve-Path $ExplicitPath).Path
        }
        throw "Specified -IsccPath not found: $ExplicitPath"
    }

    if ($env:INNO_ISCC -and (Test-Path $env:INNO_ISCC)) {
        return (Resolve-Path $env:INNO_ISCC).Path
    }

    foreach ($cmdName in @("ISCC.exe", "iscc")) {
        $cmd = Get-Command $cmdName -ErrorAction SilentlyContinue
        if ($cmd) {
            return $cmd.Source
        }
    }

    $candidates = @(
        (Join-Path $env:ProgramFiles "Inno Setup 7\ISCC.exe"),
        (Join-Path ${env:ProgramFiles(x86)} "Inno Setup 7\ISCC.exe"),
        (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 7\ISCC.exe"),
        (Join-Path ${env:ProgramFiles(x86)} "Inno Setup 6\ISCC.exe"),
        (Join-Path $env:ProgramFiles "Inno Setup 6\ISCC.exe"),
        (Join-Path $env:LOCALAPPDATA "Programs\Inno Setup 6\ISCC.exe")
    )
    foreach ($candidate in $candidates) {
        if ($candidate -and (Test-Path $candidate)) {
            return $candidate
        }
    }
    return $null
}

function Assert-RequiredFile {
    param(
        [string]$Path,
        [string]$Hint = ""
    )
    if (-not (Test-Path -Path $Path -PathType Leaf)) {
        $msg = "Required file missing: $Path"
        if ($Hint) {
            $msg += "`n  Hint: $Hint"
        }
        throw $msg
    }
}

if (-not $Version) {
    $Version = Get-CargoVersion -CargoTomlPath (Join-Path $RepoRoot "Cargo.toml")
}

$WinBin = Join-Path $RepoRoot "target\release\isovm.exe"
$StageDir = Join-Path $RepoRoot "dist\installer-stage"
$OutputDir = Join-Path $RepoRoot "dist"
$OutputBase = "IsoVM-Setup-x86_64"
$OutputExe = Join-Path $OutputDir "$OutputBase.exe"
$IssFile = Join-Path $RepoRoot "installer\isovm.iss"

Write-Host "=== Building IsoVM Windows Installer (v$Version) ==="

Push-Location $RepoRoot
try {
    # -----------------------------------------------------------------------
    # 1. Build native binary and non-exe HTML bundle (unless -SkipBuild)
    # -----------------------------------------------------------------------
    if (-not $SkipBuild) {
        Write-Host "[1/4] Building native Windows release binary (cargo build --release -p isovm-cli)..."
        & cargo build --release -p isovm-cli
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build --release -p isovm-cli failed with exit code $LASTEXITCODE"
        }

        $portableHtml = Join-Path $RepoRoot "portable\isovm.html"
        if (-not (Test-Path $portableHtml)) {
            Write-Host "[2/4] portable\isovm.html missing; building non-exe bundle..."
            $wasmFile = Join-Path $RepoRoot "target\wasm32-unknown-unknown\release\isovm_wasm.wasm"
            if (-not (Test-Path $wasmFile)) {
                & cargo build --target wasm32-unknown-unknown --release -p isovm-wasm
                if ($LASTEXITCODE -ne 0) {
                    throw "cargo build isovm-wasm failed with exit code $LASTEXITCODE"
                }
            }
            $pyBin = Find-Python
            if (-not $pyBin) {
                throw "Python 3 not found in PATH; required to run scripts\bundle_non_exe.py"
            }
            & $pyBin (Join-Path $RepoRoot "scripts\bundle_non_exe.py")
            if ($LASTEXITCODE -ne 0) {
                throw "scripts\bundle_non_exe.py failed with exit code $LASTEXITCODE"
            }
        } else {
            Write-Host "[2/4] Using existing portable\isovm.html."
        }
    } else {
        Write-Host "[1/4] Skipping builds (-SkipBuild)."
    }

    Assert-RequiredFile $WinBin "Build with: cargo build --release -p isovm-cli"
    Assert-RequiredFile (Join-Path $RepoRoot "installer\isovm.bat")
    Assert-RequiredFile (Join-Path $RepoRoot "installer\Run-IsoVM.bat")
    Assert-RequiredFile (Join-Path $RepoRoot "portable\isovm.html") "Build with: python scripts\bundle_non_exe.py"
    Assert-RequiredFile (Join-Path $RepoRoot "portable\isovm.py")
    Assert-RequiredFile (Join-Path $RepoRoot "images\fw_jump.bin")
    Assert-RequiredFile (Join-Path $RepoRoot "images\linux-rv64-Image")
    Assert-RequiredFile (Join-Path $RepoRoot "images\initramfs.cpio.gz")
    Assert-RequiredFile (Join-Path $RepoRoot "scripts\setup-x86.ps1")
    Assert-RequiredFile (Join-Path $RepoRoot "README.md")

    # -----------------------------------------------------------------------
    # 2. Stage installer payload in dist\installer-stage\
    # -----------------------------------------------------------------------
    Write-Host "[3/4] Staging installer files into $StageDir ..."
    if (Test-Path $StageDir) {
        Remove-Item -Path $StageDir -Recurse -Force
    }
    New-Item -ItemType Directory -Force -Path `
        (Join-Path $StageDir "bin"), `
        (Join-Path $StageDir "images"), `
        (Join-Path $StageDir "scripts"), `
        (Join-Path $StageDir "vms\default\snapshots") | Out-Null

    Copy-Item -Force (Join-Path $RepoRoot "installer\isovm.bat") (Join-Path $StageDir "isovm.bat")
    Copy-Item -Force (Join-Path $RepoRoot "installer\Run-IsoVM.bat") (Join-Path $StageDir "Run-IsoVM.bat")
    Copy-Item -Force (Join-Path $RepoRoot "portable\isovm.html") (Join-Path $StageDir "isovm.html")
    Copy-Item -Force (Join-Path $RepoRoot "portable\isovm.py") (Join-Path $StageDir "isovm.py")
    Copy-Item -Force (Join-Path $RepoRoot "images\fw_jump.bin") (Join-Path $StageDir "images\fw_jump.bin")
    Copy-Item -Force (Join-Path $RepoRoot "images\linux-rv64-Image") (Join-Path $StageDir "images\linux-rv64-Image")
    Copy-Item -Force (Join-Path $RepoRoot "images\initramfs.cpio.gz") (Join-Path $StageDir "images\initramfs.cpio.gz")
    Copy-Item -Force (Join-Path $RepoRoot "scripts\setup-x86.ps1") (Join-Path $StageDir "scripts\setup-x86.ps1")
    Copy-Item -Force $WinBin (Join-Path $StageDir "bin\isovm.exe")
    Copy-Item -Force (Join-Path $RepoRoot "README.md") (Join-Path $StageDir "README.md")

    $defaultVmTemplate = Join-Path $RepoRoot "installer\default-vm.toml"
    $stagedVmToml = Join-Path $StageDir "vms\default\vm.toml"
    if (Test-Path $defaultVmTemplate) {
        Copy-Item -Force $defaultVmTemplate $stagedVmToml
    } else {
        @"
[vm]
name = "default"
ram_mb = "auto"
cpu_mode = "jit"
backend = "rv64"

[network]
enabled = false
block_lan = true

[display]
headless = false
width = 1024
height = 768

[sandbox]
enabled = true
two_process = true
"@ | Set-Content -Path $stagedVmToml -Encoding UTF8
    }

    if ($SignPfx) {
        Invoke-CodeSign -FilePath (Join-Path $StageDir "bin\isovm.exe") -PfxPath $SignPfx -Password $SignPassword -TsaUrl $TimestampUrl
    }

    # Generate 8 KiB sparse 16 GiB .isodisk template (used by installer when native exe is unselected)
    $stagedDiskTemplate = Join-Path $StageDir "vms\default\disk.isodisk.template"
    & $WinBin disk create $stagedDiskTemplate --size-gb 16 | Out-Null
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $stagedDiskTemplate)) {
        $pyBin = Find-Python
        if (-not $pyBin) {
            throw "Failed to generate $stagedDiskTemplate via isovm.exe and Python 3 was not found."
        }
        & $pyBin (Join-Path $RepoRoot "portable\isovm.py") disk create $stagedDiskTemplate --size-gb 16 --force
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path $stagedDiskTemplate)) {
            throw "Failed to generate $stagedDiskTemplate."
        }
    }

    if ($StageOnly) {
        Write-Host ""
        Write-Host "Staging complete (-StageOnly): $StageDir"
        exit 0
    }

    # -----------------------------------------------------------------------
    # 3. Locate Inno Setup 6 ISCC.exe and compile installer\isovm.iss
    # -----------------------------------------------------------------------
    $resolvedIscc = Find-Iscc -ExplicitPath $IsccPath
    if (-not $resolvedIscc) {
        Write-Error @"
Inno Setup 6 compiler (ISCC.exe) was not found.
The installer payload is already staged at: $StageDir

Install Inno Setup 6 with:
  winget install JRSoftware.InnoSetup
Or pass the compiler path explicitly with:
  .\scripts\build-installer.ps1 -IsccPath "C:\Program Files (x86)\Inno Setup 6\ISCC.exe"
"@
        exit 2
    }

    Assert-RequiredFile $IssFile "Create installer\isovm.iss before compiling the installer."
    New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null

    Write-Host "[4/4] Compiling Inno Setup installer with: $resolvedIscc"
    & $resolvedIscc `
        "/DMyAppVersion=$Version" `
        "/DStageDir=$StageDir" `
        "/DOutputDir=$OutputDir" `
        "/DOutputBaseName=$OutputBase" `
        $IssFile
    if ($LASTEXITCODE -ne 0) {
        throw "ISCC.exe failed with exit code $LASTEXITCODE"
    }

    if (-not (Test-Path $OutputExe)) {
        throw "Expected installer output not found: $OutputExe"
    }

    if ($SignPfx) {
        Invoke-CodeSign -FilePath $OutputExe -PfxPath $SignPfx -Password $SignPassword -TsaUrl $TimestampUrl
    }

    $fileInfo = Get-Item $OutputExe
    $sizeMiB = [math]::Round($fileInfo.Length / 1MB, 2)
    Write-Host ""
    Write-Host "Windows installer built successfully:"
    Write-Host "  $($fileInfo.FullName) ($sizeMiB MiB)"
} finally {
    Pop-Location
}
