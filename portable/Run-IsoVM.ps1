<#
.SYNOPSIS
    Runs native IsoVM (with its own native 2D Win32 window) via isovm.dll using built-in Windows PowerShell (zero .exe, zero Admin, zero Python).
.DESCRIPTION
    Loads isovm.dll via P/Invoke (LoadLibraryW + GetProcAddress) and invokes the C-ABI
    entrypoint isovm_run_argv(argc, argv) with UTF-8 encoded arguments, exposing the full
    native IsoVM feature set (Cranelift JIT, native winit/softbuffer 2D GUI window,
    AES-256-GCM encryption, ephemeral mode, RAM lock/zeroize, QEMU x86_64 profiles).

    When invoked with no arguments, automatically locates OpenSBI + Linux kernel + initramfs
    (or extracts them from portable\isovm.html using built-in .NET, zero Python required),
    ensures a persistent sparse disk exists, and boots directly into the native 2D GUI window.
.EXAMPLE
    .\Run-IsoVM.ps1
.EXAMPLE
    .\Run-IsoVM.ps1 run --encrypt --ephemeral --headless
.EXAMPLE
    .\Run-IsoVM.ps1 disk create secret.isodisk --size-gb 8 --encrypt
.EXAMPLE
    .\Run-IsoVM.ps1 --help
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Capture all raw CLI arguments verbatim (including --iso, --ram, -c, -h, etc.) without
# [CmdletBinding()] / param() hijacking or rejecting Unix-style flags in PowerShell 5.1.
[string[]]$forwardArgs = @()
if ($null -ne $args) {
    [string[]]$forwardArgs = @($args | ForEach-Object { [string]$_ })
}

$scriptDir = Split-Path -Parent $PSCommandPath
$repoRoot = Split-Path -Parent $scriptDir

function Resolve-IsoVmDll {
    $candidates = New-Object System.Collections.Generic.List[string]
    if ($env:ISOVM_DLL) {
        $candidates.Add($env:ISOVM_DLL)
    }

    $candidates.Add((Join-Path $scriptDir 'isovm.dll'))
    $candidates.Add((Join-Path $repoRoot 'dist\isovm.dll'))
    $candidates.Add((Join-Path $repoRoot 'target\x86_64-pc-windows-gnullvm\release\isovm.dll'))
    $candidates.Add((Join-Path $repoRoot 'target\release\isovm.dll'))
    if ($env:LOCALAPPDATA) {
        $candidates.Add((Join-Path $env:LOCALAPPDATA 'IsoVM\isovm.dll'))
    }

    foreach ($cand in $candidates) {
        if ($cand -and (Test-Path -LiteralPath $cand -PathType Leaf)) {
            return @(Resolve-Path -LiteralPath $cand)[0].Path
        }
    }

    throw ("Could not find isovm.dll. Checked:`n  - " + ($candidates -join "`n  - ") +
        "`nSet `$env:ISOVM_DLL or build with: ./scripts/build-dll-windows.sh")
}

function Extract-ScriptPayloadById {
    param(
        [Parameter(Mandatory = $true)][string]$Html,
        [Parameter(Mandatory = $true)][string]$ScriptId
    )

    $marker = 'id="' + $ScriptId + '"'
    $idx = $Html.IndexOf($marker, [System.StringComparison]::OrdinalIgnoreCase)
    if ($idx -lt 0) {
        $marker = "id='" + $ScriptId + "'"
        $idx = $Html.IndexOf($marker, [System.StringComparison]::OrdinalIgnoreCase)
    }
    if ($idx -lt 0) {
        throw "Embedded payload '$ScriptId' not found in HTML bundle"
    }

    $gt = $Html.IndexOf('>', $idx + $marker.Length)
    if ($gt -lt 0) {
        throw "Malformed script tag for payload '$ScriptId'"
    }
    $contentStart = $gt + 1
    $contentEnd = $Html.IndexOf('</script>', $contentStart, [System.StringComparison]::OrdinalIgnoreCase)
    if ($contentEnd -lt 0) {
        throw "Closing </script> tag not found for payload '$ScriptId'"
    }

    return $Html.Substring($contentStart, $contentEnd - $contentStart)
}

function Extract-ImagesFromHtml {
    param(
        [Parameter(Mandatory = $true)][string]$HtmlPath,
        [Parameter(Mandatory = $true)][string]$OutDir
    )

    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
    Write-Host "[IsoVM] Extracting OpenSBI + Linux kernel + initramfs from $HtmlPath ..."
    $html = [System.IO.File]::ReadAllText($HtmlPath, [System.Text.Encoding]::UTF8)

    $specs = @(
        @{ Id = 'isovm-payload-fw';     File = 'fw_jump.bin';       Gzip = $true  },
        @{ Id = 'isovm-payload-kernel'; File = 'linux-rv64-Image';  Gzip = $true  },
        @{ Id = 'isovm-payload-initrd'; File = 'initramfs.cpio.gz'; Gzip = $false }
    )

    foreach ($spec in $specs) {
        $dest = Join-Path $OutDir $spec.File
        if (Test-Path -LiteralPath $dest -PathType Leaf) {
            continue
        }
        $rawText = Extract-ScriptPayloadById -Html $html -ScriptId $spec.Id
        $b64 = [regex]::Replace($rawText, '\s+', '')
        $rawBytes = [System.Convert]::FromBase64String($b64)

        if ($spec.Gzip) {
            $inStream = New-Object System.IO.MemoryStream(,$rawBytes)
            try {
                $gzStream = New-Object System.IO.Compression.GZipStream(
                    $inStream,
                    [System.IO.Compression.CompressionMode]::Decompress
                )
                try {
                    $outStream = [System.IO.File]::Create($dest)
                    try {
                        $gzStream.CopyTo($outStream)
                    } finally {
                        $outStream.Dispose()
                    }
                } finally {
                    $gzStream.Dispose()
                }
            } finally {
                $inStream.Dispose()
            }
        } else {
            [System.IO.File]::WriteAllBytes($dest, $rawBytes)
        }
    }
}

function Resolve-GuestImagesDir {
    $dataDir = if ($env:LOCALAPPDATA) {
        Join-Path $env:LOCALAPPDATA 'IsoVM'
    } else {
        Join-Path $HOME 'IsoVM'
    }
    $cacheImagesDir = Join-Path $dataDir 'images'

    $searchDirs = @(
        (Join-Path $scriptDir 'images'),
        (Join-Path $repoRoot 'images'),
        $cacheImagesDir
    )

    foreach ($dir in $searchDirs) {
        if ((Test-Path -LiteralPath (Join-Path $dir 'fw_jump.bin') -PathType Leaf) -and
            (Test-Path -LiteralPath (Join-Path $dir 'linux-rv64-Image') -PathType Leaf) -and
            (Test-Path -LiteralPath (Join-Path $dir 'initramfs.cpio.gz') -PathType Leaf)) {
            return @(Resolve-Path -LiteralPath $dir)[0].Path
        }
    }

    $htmlCandidates = @(
        (Join-Path $scriptDir 'isovm.html'),
        (Join-Path $repoRoot 'portable\isovm.html'),
        (Join-Path $repoRoot 'dist\isovm-web.html')
    )
    foreach ($html in $htmlCandidates) {
        if (Test-Path -LiteralPath $html -PathType Leaf) {
            Extract-ImagesFromHtml -HtmlPath @(Resolve-Path -LiteralPath $html)[0].Path -OutDir $cacheImagesDir
            return @(Resolve-Path -LiteralPath $cacheImagesDir)[0].Path
        }
    }

    throw "Could not find guest Linux images (images\fw_jump.bin, linux-rv64-Image, initramfs.cpio.gz) or portable\isovm.html to extract them from."
}

$dllPath = Resolve-IsoVmDll

if (-not ('IsoVmDllHost' -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

public static class IsoVmDllHost {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr LoadLibraryW(string lpLibFileName);

    [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
    private static extern IntPtr GetProcAddress(IntPtr hModule, string procName);

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate int RunArgvDelegate(int argc, IntPtr[] argv);

    private static readonly object SyncRoot = new object();
    private static IntPtr CachedModule = IntPtr.Zero;
    private static RunArgvDelegate CachedFn = null;

    private static RunArgvDelegate EnsureLoaded(string dllPath) {
        lock (SyncRoot) {
            if (CachedModule != IntPtr.Zero && CachedFn != null) {
                return CachedFn;
            }
            IntPtr module = LoadLibraryW(dllPath);
            if (module == IntPtr.Zero) {
                int err = Marshal.GetLastWin32Error();
                throw new InvalidOperationException(
                    "Failed to load '" + dllPath + "' (Win32 error " + err + ").");
            }
            IntPtr proc = GetProcAddress(module, "isovm_run_argv");
            if (proc == IntPtr.Zero) {
                int err = Marshal.GetLastWin32Error();
                throw new InvalidOperationException(
                    "Export 'isovm_run_argv' not found in '" + dllPath + "' (Win32 error " + err + ").");
            }
            CachedModule = module;
            CachedFn = (RunArgvDelegate)Marshal.GetDelegateForFunctionPointer(
                proc, typeof(RunArgvDelegate));
            return CachedFn;
        }
    }

    public static int Run(string dllPath, string[] args) {
        RunArgvDelegate fn = EnsureLoaded(dllPath);

        List<IntPtr> allocs = new List<IntPtr>();
        try {
            int count = (args != null ? args.Length : 0) + 1;
            IntPtr[] argv = new IntPtr[count];

            byte[] progBytes = Encoding.UTF8.GetBytes("isovm\0");
            IntPtr progPtr = Marshal.AllocHGlobal(progBytes.Length);
            Marshal.Copy(progBytes, 0, progPtr, progBytes.Length);
            allocs.Add(progPtr);
            argv[0] = progPtr;

            if (args != null) {
                for (int i = 0; i < args.Length; i++) {
                    string a = args[i] != null ? args[i] : "";
                    byte[] utf8 = Encoding.UTF8.GetBytes(a + "\0");
                    IntPtr p = Marshal.AllocHGlobal(utf8.Length);
                    Marshal.Copy(utf8, 0, p, utf8.Length);
                    allocs.Add(p);
                    argv[i + 1] = p;
                }
            }

            return fn(count, argv);
        } finally {
            foreach (IntPtr ptr in allocs) {
                Marshal.FreeHGlobal(ptr);
            }
        }
    }
}
"@
}

if ($forwardArgs.Length -eq 0) {
    # Default zero-arg launch: open the native 2D Win32 GUI window directly.
    $imagesDir = Resolve-GuestImagesDir
    $dataDir = if ($env:LOCALAPPDATA) {
        Join-Path $env:LOCALAPPDATA 'IsoVM'
    } else {
        Join-Path $HOME 'IsoVM'
    }
    New-Item -ItemType Directory -Path $dataDir -Force | Out-Null
    $diskPath = Join-Path $dataDir 'disk.isodisk'
    if (-not (Test-Path -LiteralPath $diskPath -PathType Leaf)) {
        $mkCode = [IsoVmDllHost]::Run($dllPath, [string[]]@('disk', 'create', $diskPath, '--size-gb', '16'))
        if ($mkCode -ne 0) {
            exit $mkCode
        }
    }

    [string[]]$forwardArgs = @(
        'run',
        '--ram', '512M',
        '--cpu-mode', 'jit',
        '--firmware', (Join-Path $imagesDir 'fw_jump.bin'),
        '--kernel',   (Join-Path $imagesDir 'linux-rv64-Image'),
        '--initrd',   (Join-Path $imagesDir 'initramfs.cpio.gz'),
        '--disk',     $diskPath
    )
}

$exitCode = [IsoVmDllHost]::Run($dllPath, $forwardArgs)
exit $exitCode
