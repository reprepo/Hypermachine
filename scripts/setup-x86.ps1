# IsoVM (Hypermachine) - Zero-Admin x86_64 / Windows 10 & 11 Guest Setup (Windows)
#
# Quick check from PowerShell 5.1+ (no Admin rights required):
#   irm https://raw.githubusercontent.com/reprepo/Hypermachine/main/scripts/setup-x86.ps1 | iex
#
# Local usage with optional ISO downloads:
#   powershell -ExecutionPolicy Bypass -File .\scripts\setup-x86.ps1
#   powershell -ExecutionPolicy Bypass -File .\scripts\setup-x86.ps1 -FetchReactOS
#   powershell -ExecutionPolicy Bypass -File .\scripts\setup-x86.ps1 -FetchVirtIO

& {
    param(
        [string]$InstallDir = $(if ($env:ISOVM_DIR) { $env:ISOVM_DIR } else { "$env:LOCALAPPDATA\IsoVM" }),
        [string]$ImagesDir = "",
        [switch]$FetchReactOS,
        [switch]$FetchVirtIO
    )

    $ErrorActionPreference = "Stop"

    # Enable TLS 1.2 on Windows PowerShell 5.1
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    } catch {}

    $PortableQemuDir = Join-Path $InstallDir "qemu"
    $VirtioWinUrl = "https://fedorapeople.org/groups/virt/virtio-win/direct-downloads/stable-virtio/virtio-win.iso"

    if ([string]::IsNullOrWhiteSpace($ImagesDir)) {
        if ($PSScriptRoot -and (Test-Path (Join-Path $PSScriptRoot "..\Cargo.toml"))) {
            $ImagesDir = Join-Path (Resolve-Path (Join-Path $PSScriptRoot "..")).Path "images"
        } elseif (Test-Path (Join-Path $InstallDir "images")) {
            $ImagesDir = Join-Path $InstallDir "images"
        } else {
            $ImagesDir = Join-Path (Get-Location).Path "images"
        }
    }

    function Find-QemuBinary {
        param([string]$ExeName)

        $cmd = Get-Command $ExeName -ErrorAction SilentlyContinue
        if ($cmd -and $cmd.Source -and (Test-Path $cmd.Source)) {
            return $cmd.Source
        }

        $SearchDirs = @(
            $PortableQemuDir,
            (Join-Path $PortableQemuDir "bin"),
            "$env:LOCALAPPDATA\IsoVM\qemu",
            "$env:USERPROFILE\scoop\apps\qemu\current",
            "C:\Program Files\qemu",
            "C:\Program Files (x86)\qemu"
        )

        foreach ($dir in $SearchDirs) {
            if ($dir) {
                $cand = Join-Path $dir $ExeName
                if (Test-Path $cand) {
                    return $cand
                }
            }
        }
        return $null
    }

    function Find-OvmfFirmware {
        param([string]$QemuDir)

        $Candidates = @()
        if ($QemuDir) {
            $Candidates += @(
                (Join-Path $QemuDir "share\edk2-x86_64-code.fd"),
                (Join-Path $QemuDir "share\OVMF_CODE.fd"),
                (Join-Path $QemuDir "edk2-x86_64-code.fd"),
                (Join-Path $QemuDir "OVMF_CODE.fd")
            )
        }
        $Candidates += @(
            (Join-Path $PortableQemuDir "share\edk2-x86_64-code.fd"),
            (Join-Path $PortableQemuDir "ovmf\OVMF_CODE.fd"),
            (Join-Path $PortableQemuDir "OVMF_CODE.fd"),
            "$env:USERPROFILE\scoop\apps\qemu\current\share\edk2-x86_64-code.fd",
            "C:\Program Files\qemu\share\edk2-x86_64-code.fd"
        )

        foreach ($cand in $Candidates) {
            if ($cand -and (Test-Path $cand)) {
                return $cand
            }
        }
        return $null
    }

    function Check-WhpxStatus {
        $result = @{
            Available = $false
            State     = "Not detected"
            Detail    = ""
        }

        $whpxDll = Join-Path $env:SystemRoot "System32\WinHvPlatform.dll"
        $hasDll = Test-Path $whpxDll

        # Check Win32_OptionalFeature (works without Admin on Windows 10/11)
        $featureState = $null
        try {
            $feat = Get-CimInstance -ClassName Win32_OptionalFeature -Filter "Name='HypervisorPlatform'" -ErrorAction Stop
            if ($feat) {
                $featureState = $feat.InstallState
            }
        } catch {
            try {
                $feat = Get-WmiObject -Class Win32_OptionalFeature -Filter "Name='HypervisorPlatform'" -ErrorAction Stop
                if ($feat) {
                    $featureState = $feat.InstallState
                }
            } catch {}
        }

        $hypervisorPresent = $false
        try {
            $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
            if ($cs -and $cs.HypervisorPresent) {
                $hypervisorPresent = $true
            }
        } catch {}

        # InstallState == 1 means Enabled
        if ($featureState -eq 1 -and $hasDll) {
            $result.Available = $true
            $result.State = "Enabled"
            $result.Detail = "Windows Hypervisor Platform (WHPX) is active - near-native hardware acceleration!"
        } elseif ($hasDll -and $hypervisorPresent) {
            $result.Available = $true
            $result.State = "Likely available"
            $result.Detail = "WinHvPlatform.dll and hypervisor detected (WHPX acceleration ready)."
        } elseif ($featureState -eq 2) {
            $result.Available = $false
            $result.State = "Disabled"
            $result.Detail = "WHPX feature is disabled. IsoVM will use zero-admin TCG software fallback."
        } else {
            $result.Available = $false
            $result.State = "Unavailable"
            $result.Detail = "WinHvPlatform.dll not active. IsoVM will use zero-admin TCG software fallback."
        }

        return $result
    }

    function Download-ReactOS {
        param([string]$OutDir)

        New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
        $OutIso = Join-Path $OutDir "reactos-live.iso"
        Write-Host ""
        Write-Host "[ReactOS] Fetching free open-source ReactOS LiveCD -> $OutIso" -ForegroundColor Cyan

        $Headers = @{ "User-Agent" = "IsoVM-Setup/1.0" }
        $DownloadUrl = $env:REACTOS_URL

        if ([string]::IsNullOrWhiteSpace($DownloadUrl)) {
            try {
                $Release = Invoke-RestMethod -Uri "https://api.github.com/repos/reactos/reactos/releases/latest" -Headers $Headers -ErrorAction Stop
                $Asset = $Release.assets | Where-Object { $_.name -match "live.*\.(zip|iso)$" } | Select-Object -First 1
                if ($Asset) {
                    $DownloadUrl = $Asset.browser_download_url
                }
            } catch {}
        }

        if ([string]::IsNullOrWhiteSpace($DownloadUrl)) {
            $DownloadUrl = "https://sourceforge.net/projects/reactos/files/ReactOS/0.4.14/ReactOS-0.4.14-release-0-ge627a07-live.zip/download"
        }

        $TempDir = Join-Path $env:TEMP ("isovm-reactos-" + [Guid]::NewGuid().ToString("N"))
        New-Item -ItemType Directory -Force -Path $TempDir | Out-Null
        try {
            $TempFile = Join-Path $TempDir "reactos-download.zip"
            Write-Host "  Downloading: $DownloadUrl"
            Invoke-WebRequest -Uri $DownloadUrl -OutFile $TempFile -Headers $Headers -UseBasicParsing

            if ($DownloadUrl -like "*.iso") {
                Move-Item -Force $TempFile $OutIso
            } else {
                Write-Host "  Extracting .iso from ZIP archive..."
                $ExtractDir = Join-Path $TempDir "extracted"
                Expand-Archive -Path $TempFile -DestinationPath $ExtractDir -Force
                $IsoFile = Get-ChildItem -Path $ExtractDir -Recurse -Filter "*.iso" | Select-Object -First 1
                if (-not $IsoFile) {
                    throw "No .iso file found inside downloaded ReactOS archive."
                }
                Move-Item -Force $IsoFile.FullName $OutIso
            }
            $SizeMb = [math]::Round((Get-Item $OutIso).Length / 1MB, 1)
            Write-Host "  [OK] ReactOS LiveCD ready: $OutIso ($SizeMb MB)" -ForegroundColor Green
        } finally {
            Remove-Item -Recurse -Force $TempDir -ErrorAction SilentlyContinue
        }
    }

    function Download-VirtIO {
        param([string]$OutDir)

        New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
        $OutIso = Join-Path $OutDir "virtio-win.iso"
        Write-Host ""
        Write-Host "[VirtIO] Downloading stable VirtIO Windows drivers ISO -> $OutIso" -ForegroundColor Cyan
        Write-Host "  URL: $VirtioWinUrl"
        Invoke-WebRequest -Uri $VirtioWinUrl -OutFile $OutIso -UseBasicParsing
        $SizeMb = [math]::Round((Get-Item $OutIso).Length / 1MB, 1)
        Write-Host "  [OK] VirtIO drivers ISO ready: $OutIso ($SizeMb MB)" -ForegroundColor Green
    }

    Write-Host ""
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host "  IsoVM (Hypermachine) - x86_64 & Windows Guest Setup"        -ForegroundColor Cyan
    Write-Host "============================================================" -ForegroundColor Cyan

    # 1. Check QEMU x86_64
    $QemuExe = Find-QemuBinary -ExeName "qemu-system-x86_64.exe"
    $QemuImg = Find-QemuBinary -ExeName "qemu-img.exe"
    $QemuDir = if ($QemuExe) { Split-Path -Parent $QemuExe } else { $null }
    $OvmfPath = Find-OvmfFirmware -QemuDir $QemuDir
    $Whpx = Check-WhpxStatus

    Write-Host ""
    Write-Host "[1/3] Checking QEMU x86_64 & UEFI Firmware..." -ForegroundColor White
    if ($QemuExe) {
        Write-Host "  [OK]   qemu-system-x86_64.exe: $QemuExe" -ForegroundColor Green
    } else {
        Write-Host "  [MISS] qemu-system-x86_64.exe: not found in PATH, $PortableQemuDir, or C:\Program Files\qemu\" -ForegroundColor Yellow
    }

    if ($QemuImg) {
        Write-Host "  [OK]   qemu-img.exe:           $QemuImg" -ForegroundColor Green
    } else {
        Write-Host "  [MISS] qemu-img.exe:           not found" -ForegroundColor Yellow
    }

    if ($OvmfPath) {
        Write-Host "  [OK]   OVMF UEFI firmware:     $OvmfPath" -ForegroundColor Green
    } else {
        Write-Host "  [INFO] OVMF UEFI firmware:     not found (bundled inside QEMU's share\ folder)" -ForegroundColor Yellow
    }

    Write-Host "  [INFO] TPM 2.0 (swtpm):        not supported on Windows hosts; pass --no-tpm for Windows 11 VMs" -ForegroundColor Yellow

    Write-Host ""
    Write-Host "[2/3] Checking Windows Hypervisor Platform (WHPX)..." -ForegroundColor White
    if ($Whpx.Available) {
        Write-Host "  [OK]   WHPX: $($Whpx.State) - $($Whpx.Detail)" -ForegroundColor Green
    } else {
        Write-Host "  [INFO] WHPX: $($Whpx.State) - $($Whpx.Detail)" -ForegroundColor Yellow
        Write-Host "         To enable fast WHPX acceleration later (optional, requires Admin):"
        Write-Host "           Open 'Turn Windows features on or off' -> enable 'Windows Hypervisor Platform'"
    }

    Write-Host ""
    Write-Host "[3/3] How to Install QEMU on Windows" -ForegroundColor White
    if (-not $QemuExe) {
        New-Item -ItemType Directory -Force -Path $PortableQemuDir | Out-Null
        Write-Host "  Option A (0 Admin - Scoop package manager):" -ForegroundColor Cyan
        Write-Host "    scoop install qemu"
        Write-Host ""
        Write-Host "  Option B (0 Admin - Portable folder):" -ForegroundColor Cyan
        Write-Host "    Extract portable QEMU binaries (qemu-system-x86_64.exe, qemu-img.exe, DLLs, share\)"
        Write-Host "    directly into:"
        Write-Host "      $PortableQemuDir"
        Write-Host "    IsoVM automatically detects QEMU in %LOCALAPPDATA%\IsoVM\qemu\!"
        Write-Host ""
        Write-Host "  Option C (winget installer):" -ForegroundColor Cyan
        Write-Host "    winget install SoftwareFreedomConservancy.QEMU"
    } else {
        Write-Host "  QEMU is already installed and ready for IsoVM!" -ForegroundColor Green
        Write-Host "  Portable fallback folder (0 Admin): $PortableQemuDir"
    }

    if ($FetchReactOS) {
        Download-ReactOS -OutDir $ImagesDir
    }
    if ($FetchVirtIO) {
        Download-VirtIO -OutDir $ImagesDir
    }

    Write-Host ""
    Write-Host "=== Official Guest ISOs & VirtIO Drivers ===" -ForegroundColor Cyan
    Write-Host "  * Windows 11 Official ISO: https://www.microsoft.com/software-download/windows11"
    Write-Host "  * Windows 10 Official ISO: https://www.microsoft.com/software-download/windows10ISO"
    Write-Host "  * VirtIO Windows Drivers ISO (fast disk/net drivers for Windows Setup):"
    Write-Host "      $VirtioWinUrl"
    Write-Host "  * Free Open-Source ReactOS LiveCD (0 license needed):"
    Write-Host "      https://reactos.org/download/  (or re-run with -FetchReactOS)"

    Write-Host ""
    Write-Host "=== Exact IsoVM Commands (Windows 11, Windows 10, ReactOS) ===" -ForegroundColor Cyan
    Write-Host "  # 1. Check x86_64 runtime readiness"
    Write-Host "  isovm.exe windows check"
    Write-Host ""
    Write-Host "  # 2. Windows 11 on Windows hosts (UEFI, 4 GiB RAM, 4 vCPUs, 64 GiB disk)"
    Write-Host "  #    Note: software TPM 2.0 (swtpm) is currently only supported on Linux/Unix hosts."
    Write-Host "  #    On Windows hosts, pass --no-tpm when initializing or launching Windows 11 VMs."
    Write-Host "  isovm.exe windows init vms\win11 --profile win11 --no-tpm --iso `"`$env:USERPROFILE\Downloads\Win11.iso`" --ram 4G --cpus 4 --disk-gb 64"
    Write-Host ""
    Write-Host "  #    With fast VirtIO storage/network drivers ISO:"
    Write-Host "  isovm.exe windows init vms\win11 --profile win11 --no-tpm --iso `"`$env:USERPROFILE\Downloads\Win11.iso`" --drivers-iso images\virtio-win.iso --ram 4G --cpus 4 --disk-gb 64"
    Write-Host ""
    Write-Host "  # 3. Windows 10 (2 GiB RAM, 2 vCPUs)"
    Write-Host "  isovm.exe windows init vms\win10 --profile win10 --iso `"`$env:USERPROFILE\Downloads\Win10.iso`" --ram 2G --cpus 2"
    Write-Host ""
    Write-Host "  # 4. Free ReactOS LiveCD (legacy profile, instant zero-license test)"
    Write-Host "  isovm.exe windows init vms\reactos --profile legacy --iso images\reactos-live.iso"
    Write-Host ""
    Write-Host "  # 5. Boot in native desktop window (auto WHPX acceleration + TCG fallback)"
    Write-Host "  isovm.exe run --config vms\win11\vm.toml"
    Write-Host ""
    Write-Host "  #    Or boot in VNC mode (connect any VNC viewer to 127.0.0.1:5900)"
    Write-Host "  isovm.exe run --config vms\win11\vm.toml --vnc 127.0.0.1:0"
    Write-Host ""
} @args
