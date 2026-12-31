# IsoVM (Hypermachine) - One-Command Zero-Admin Installer for Windows 10/11 (x86_64)
#
# Quick install (no Admin, no Rust, no Git needed):
#   irm https://raw.githubusercontent.com/reprepo/Hypermachine/main/scripts/install.ps1 | iex
#
# Portable USB install:
#   powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1 -InstallDir "E:\IsoVM" -Portable

& {
    param(
        [string]$InstallDir = $(if ($env:ISOVM_DIR) { $env:ISOVM_DIR } else { "$env:LOCALAPPDATA\IsoVM" }),
        [string]$Repo = $(if ($env:ISOVM_REPO) { $env:ISOVM_REPO } else { "reprepo/Hypermachine" }),
        [switch]$Portable,
        [switch]$SkipShortcut,
        [switch]$RequireChecksum,
        [int]$RamMb = $(if ($env:ISOVM_RAM_MB) { [int]$env:ISOVM_RAM_MB } else { 512 })
    )

    $ErrorActionPreference = "Stop"

    # Ensure TLS 1.2 is enabled on Windows PowerShell 5.1 for GitHub API/downloads
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    } catch {}

    Write-Host ""
    Write-Host "====================================================" -ForegroundColor Cyan
    Write-Host "  IsoVM (Hypermachine) - Zero-Admin Windows Setup"    -ForegroundColor Cyan
    Write-Host "====================================================" -ForegroundColor Cyan
    Write-Host "Install folder: $InstallDir"

    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $InstallDir "images") | Out-Null
    New-Item -ItemType Directory -Force -Path (Join-Path $InstallDir "vms\default\snapshots") | Out-Null

    $ExeDest = Join-Path $InstallDir "isovm.exe"
    $ScriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { "" }

    $LocalFound = $false
    if ($ScriptDir -ne "") {
        $Candidates = @(
            (Join-Path $ScriptDir "isovm.exe"),
            (Join-Path $ScriptDir "..\isovm.exe"),
            (Join-Path $ScriptDir "..\target\x86_64-pc-windows-gnullvm\release\isovm.exe"),
            (Join-Path $ScriptDir "..\target\release\isovm.exe")
        )
        foreach ($cand in $Candidates) {
            if (Test-Path $cand) {
                Write-Host "[1/4] Copying local isovm.exe from $cand..."
                Copy-Item -Force $cand $ExeDest
                $LocalFound = $true
                break
            }
        }
    }

    if (-not $LocalFound) {
        Write-Host "[1/4] Downloading latest self-contained Windows bundle from GitHub ($Repo)..."
        $Headers = @{ "User-Agent" = "IsoVM-Installer" }
        $Release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers $Headers
        $Asset = $Release.assets | Where-Object { $_.name -like "*windows*x86_64*.zip" } | Select-Object -First 1
        if (-not $Asset) {
            throw "No Windows x86_64 portable ZIP found in the latest release of $Repo."
        }
        $ZipPath = Join-Path $env:TEMP $Asset.name
        $SizeMb = [math]::Round($Asset.size / 1MB, 1)
        Write-Host "      Fetching $($Asset.name) ($SizeMb MB)..."
        Invoke-WebRequest -Uri $Asset.browser_download_url -OutFile $ZipPath -UseBasicParsing -Headers $Headers

        # Verify archive integrity against SHA256SUMS.txt if published with this release
        $ChecksumsAsset = $Release.assets | Where-Object { $_.name -eq "SHA256SUMS.txt" } | Select-Object -First 1
        if ($ChecksumsAsset) {
            $SumsPath = Join-Path $env:TEMP "isovm-SHA256SUMS.txt"
            $ExpectedHash = $null
            try {
                Invoke-WebRequest -Uri $ChecksumsAsset.browser_download_url -OutFile $SumsPath -UseBasicParsing -Headers $Headers
                foreach ($Line in (Get-Content -Path $SumsPath)) {
                    if ([string]::IsNullOrWhiteSpace($Line)) { continue }
                    $Trimmed = $Line.Trim()
                    if ($Trimmed -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
                        $CandidateHash = $Matches[1].ToLowerInvariant()
                        $CandidateFile = [System.IO.Path]::GetFileName($Matches[2].Trim())
                        if ($CandidateFile -ieq $Asset.name) {
                            $ExpectedHash = $CandidateHash
                            break
                        }
                    }
                }
            } catch {
                Remove-Item -Force -ErrorAction SilentlyContinue $ZipPath
                throw
            } finally {
                Remove-Item -Force -ErrorAction SilentlyContinue $SumsPath
            }

            if ($ExpectedHash) {
                $ActualHash = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
                if ($ActualHash -ieq $ExpectedHash) {
                    Write-Host "      SHA-256 verified: $($ActualHash.Substring(0, 16))... ($($Asset.name))" -ForegroundColor Green
                } else {
                    Remove-Item -Force -ErrorAction SilentlyContinue $ZipPath
                    throw "SHA-256 checksum mismatch for $($Asset.name)! Expected $ExpectedHash, got $ActualHash. Removed downloaded archive and aborted installation."
                }
            } elseif ($RequireChecksum) {
                Remove-Item -Force -ErrorAction SilentlyContinue $ZipPath
                throw "SHA256SUMS.txt did not contain an entry for $($Asset.name). Aborting because -RequireChecksum was specified."
            } else {
                Write-Host "      Warning: SHA256SUMS.txt did not contain an entry for $($Asset.name); skipping checksum verification." -ForegroundColor Yellow
            }
        } elseif ($RequireChecksum) {
            Remove-Item -Force -ErrorAction SilentlyContinue $ZipPath
            throw "SHA256SUMS.txt not found in release $($Release.tag_name) of $Repo. Aborting because -RequireChecksum was specified."
        } else {
            Write-Host "      Warning: SHA256SUMS.txt not found in release $($Release.tag_name); skipping checksum verification." -ForegroundColor Yellow
        }

        Expand-Archive -Path $ZipPath -DestinationPath $InstallDir -Force
        Remove-Item -Force $ZipPath
        Get-ChildItem -Path $InstallDir -Recurse -File | Unblock-File -ErrorAction SilentlyContinue
    } elseif ($ScriptDir -ne "") {
        foreach ($ImgDir in @((Join-Path $ScriptDir "images"), (Join-Path $ScriptDir "..\images"))) {
            if (Test-Path $ImgDir) {
                Write-Host "[2/4] Copying local guest firmware and Linux images..."
                foreach ($f in @("fw_jump.bin", "linux-rv64-Image", "initramfs.cpio.gz")) {
                    $src = Join-Path $ImgDir $f
                    if (Test-Path $src) {
                        Copy-Item -Force $src (Join-Path $InstallDir "images\$f")
                    }
                }
                break
            }
        }
    }

    if (-not (Test-Path $ExeDest)) {
        throw "Installation failed: $ExeDest was not found after extraction."
    }

    Write-Host "[2/4] Checking guest images..."
    $MissingImages = @()
    foreach ($f in @("fw_jump.bin", "linux-rv64-Image", "initramfs.cpio.gz")) {
        if (-not (Test-Path (Join-Path $InstallDir "images\$f"))) {
            $MissingImages += $f
        }
    }
    if ($MissingImages.Count -eq 0) {
        Write-Host "      OpenSBI + Alpine RISC-V Linux + initramfs ready!" -ForegroundColor Green
    } else {
        Write-Host "      Missing guest images: $($MissingImages -join ', ')" -ForegroundColor Yellow
    }

    Write-Host "[3/4] Initializing default VM profile (RAM: $RamMb MiB, 16 GiB sparse CoW disk)..."
    $DefaultVmDir = Join-Path $InstallDir "vms\default"
    $VmTomlPath = Join-Path $DefaultVmDir "vm.toml"
    $DiskPath = Join-Path $DefaultVmDir "disk.isodisk"
    $InitOk = $false
    for ($attempt = 1; $attempt -le 2; $attempt++) {
        try {
            if (-not (Test-Path $VmTomlPath)) {
                & $ExeDest --ram "${RamMb}M" init $DefaultVmDir
            } elseif (-not (Test-Path $DiskPath)) {
                & $ExeDest disk create $DiskPath --size-gb 16
            }
            $InitOk = $true
            break
        } catch {
            if ($attempt -eq 1) {
                Start-Sleep -Seconds 2
            } else {
                Write-Host "      Warning: Windows denied executing isovm.exe ($($_.Exception.Message))." -ForegroundColor Yellow
                Write-Host "      This is usually caused by Windows Defender / SmartScreen / Smart App Control" -ForegroundColor Yellow
                Write-Host "      or an organization policy restricting unsigned .exe files in AppData." -ForegroundColor Yellow
                Write-Host "      Check Windows Security -> Protection history, or try running:" -ForegroundColor Yellow
                Write-Host "        & `"$ExeDest`" info" -ForegroundColor Yellow
            }
        }
    }

    # Create convenient double-click launchers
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
        Write-Host "[4/4] Configuring User PATH and Desktop shortcut (0 Admin rights)..."
        $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
        if ($UserPath -notlike "*$InstallDir*") {
            $NewPath = if ([string]::IsNullOrWhiteSpace($UserPath)) { $InstallDir } else { "$UserPath;$InstallDir" }
            [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
            Write-Host "      Added $InstallDir to User PATH."
        }
        if (-not $SkipShortcut) {
            try {
                $Desktop = [Environment]::GetFolderPath("Desktop")
                if ($Desktop -and (Test-Path $Desktop)) {
                    $Shell = New-Object -ComObject WScript.Shell
                    $Shortcut = $Shell.CreateShortcut((Join-Path $Desktop "IsoVM Linux.lnk"))
                    $Shortcut.TargetPath = Join-Path $InstallDir "Run-IsoVM.bat"
                    $Shortcut.WorkingDirectory = $InstallDir
                    $Shortcut.Description = "Launch IsoVM (Hypermachine) 64-bit RISC-V Linux VM"
                    $Shortcut.Save()
                    Write-Host "      Created Desktop shortcut: IsoVM Linux.lnk"
                }
            } catch {
                Write-Host "      (Skipped Desktop shortcut: $($_.Exception.Message))" -ForegroundColor DarkGray
            }
        }
    } else {
        Write-Host "[4/4] Portable mode enabled - no User PATH or Desktop changes made."
    }

    Write-Host ""
    Write-Host "IsoVM installed successfully! (0 Admin rights used)" -ForegroundColor Green
    Write-Host "  GUI Window:     $(Join-Path $InstallDir 'Run-IsoVM.bat')"
    Write-Host "  Serial Console: $(Join-Path $InstallDir 'Run-IsoVM-Headless.bat')"
    Write-Host "  CLI Check:      $ExeDest info --ram ${RamMb}M"
    Write-Host ""
} @args
