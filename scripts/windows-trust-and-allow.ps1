<#
.SYNOPSIS
    Luottaa IsoVM:n koodiallekirjoitussertifikaatteihin ja luo sallimissäännöt
    AppLockerille, WDAC:lle (App Control for Business) ja Software Restriction
    Policies -käytännölle (SRP).

.DESCRIPTION
    Aja järjestelmänvalvojan PowerShellissä (Run as Administrator) samassa
    kansiossa, jossa isovm-root-ca.cer, isovm-codesign.cer ja isovm.exe ovat.

.EXAMPLE
    # Vain sertifikaattien luottamus + allekirjoituksen tarkistus:
    .\windows-trust-and-allow.ps1 -TrustCert

.EXAMPLE
    # Sertifikaatit + AppLocker + SRP + WDAC-politiikkatiedoston generointi:
    .\windows-trust-and-allow.ps1 -All
#>
[CmdletBinding()]
param(
    [string]$RootCertPath   = ".\isovm-root-ca.cer",
    [string]$SignerCertPath = ".\isovm-codesign.cer",
    [string]$ExePath        = ".\isovm.exe",
    [string]$WdacOutDir     = ".\wdac-policy",
    [switch]$TrustCert,
    [switch]$AppLocker,
    [switch]$WDAC,
    [switch]$SRP,
    [switch]$All
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($All) {
    $TrustCert = $true
    $AppLocker = $true
    $WDAC      = $true
    $SRP       = $true
}

if (-not ($TrustCert -or $AppLocker -or $WDAC -or $SRP)) {
    Write-Host "Valitse vähintään yksi kytkin: -TrustCert, -AppLocker, -WDAC, -SRP tai -All" -ForegroundColor Yellow
    exit 1
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).
    IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    throw "Aja tämä skripti järjestelmänvalvojan PowerShellissä (Run as Administrator)."
}

# 1. Sertifikaattien tuonti (Trusted Root + Trusted Publishers)
if ($TrustCert) {
    Write-Host "=== [1] Tuodaan sertifikaatit luotettuihin säilöihin ===" -ForegroundColor Cyan
    Import-Certificate -FilePath $RootCertPath   -CertStoreLocation "Cert:\LocalMachine\Root"             | Out-Null
    Import-Certificate -FilePath $SignerCertPath -CertStoreLocation "Cert:\LocalMachine\TrustedPublisher" | Out-Null

    if (Test-Path $ExePath) {
        $sig = Get-AuthenticodeSignature -FilePath $ExePath
        Write-Host ("  Allekirjoituksen tila: {0} ({1})" -f $sig.Status, $sig.StatusMessage)
        if ($sig.Status -ne "Valid") {
            Write-Warning "Allekirjoitus ei ole tilassa Valid. Tarkista sertifikaattiketju ja kellonaika."
        }
    }
}

# 2. AppLocker (Publisher-sääntö)
if ($AppLocker) {
    Write-Host "=== [2] Lisätään AppLocker Publisher-sääntö ===" -ForegroundColor Cyan
    Set-Service -Name AppIDSvc -StartupType Automatic
    Start-Service -Name AppIDSvc

    $fileInfo = Get-AppLockerFileInformation -Path $ExePath
    $policy   = New-AppLockerPolicy -FileInformation $fileInfo -RuleType Publisher -User Everyone -Optimize
    Set-AppLockerPolicy -PolicyObject $policy -Merge
    Write-Host "  AppLocker Publisher-sääntö yhdistetty paikalliseen käytäntöön."
}

# 3. WDAC / App Control for Business (luo XML + käännetty .cip)
if ($WDAC) {
    Write-Host "=== [3] Luodaan WDAC / App Control for Business -politiikka ===" -ForegroundColor Cyan
    New-Item -ItemType Directory -Force -Path $WdacOutDir | Out-Null
    $xmlPath = Join-Path $WdacOutDir "IsoVM-WDAC.xml"
    $cipPath = Join-Path $WdacOutDir "IsoVM-WDAC.cip"

    $rules = New-CIPolicyRule -DriverFilePath $ExePath -Level FilePublisher -Fallback Publisher
    New-CIPolicy -FilePath $xmlPath -Rules $rules -UserPEs
    ConvertFrom-CIPolicy -XmlFilePath $xmlPath -BinaryFilePath $cipPath | Out-Null

    Write-Host "  Luotu XML: $xmlPath"
    Write-Host "  Luotu CIP: $cipPath"
    Write-Host "  HUOM: Yhdistä olemassa olevaan WDAC-pohjapolitiikkaan (Merge-CIPolicy / Add-SignerRule)" -ForegroundColor Yellow
    Write-Host "        tai muunna Supplemental-politiikaksi ennen käyttöönottoa (CiTool --update-policy)." -ForegroundColor Yellow
}

# 4. Software Restriction Policies (SRP – sertifikaattisäännöt)
if ($SRP) {
    Write-Host "=== [4] Otetaan SRP-sertifikaattisäännöt käyttöön ja sallitaan sertifikaatti ===" -ForegroundColor Cyan
    $srpBase = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers"
    New-Item -Path $srpBase -Force | Out-Null
    Set-ItemProperty -Path $srpBase -Name "AuthenticodeEnabled" -Type DWord -Value 1

    # 262144 (0x40000) = Unrestricted (SAFER_LEVELID_FULLYTRUSTED)
    $ruleGuid = "{$([guid]::NewGuid().ToString().ToUpper())}"
    $certRuleKey = Join-Path $srpBase "262144\Certificates\$ruleGuid"
    New-Item -Path $certRuleKey -Force | Out-Null

    $certBytes = [System.IO.File]::ReadAllBytes((Resolve-Path $SignerCertPath))
    Set-ItemProperty -Path $certRuleKey -Name "ItemData"     -Type Binary -Value $certBytes
    Set-ItemProperty -Path $certRuleKey -Name "SaferFlags"   -Type DWord  -Value 0
    Set-ItemProperty -Path $certRuleKey -Name "Description"  -Type String -Value "Allow IsoVM Code Signing"
    Set-ItemProperty -Path $certRuleKey -Name "LastModified" -Type QWord  -Value ([DateTime]::UtcNow.ToFileTimeUtc())

    Write-Host "  SRP AuthenticodeEnabled=1 ja sertifikaattisääntö lisätty: $certRuleKey"
}
