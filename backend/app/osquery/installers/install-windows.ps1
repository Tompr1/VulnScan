# Installs osquery for @@CLIENT@@ (v0cday) and connects it to the platform.
# Run from an elevated PowerShell in this folder:
#   powershell -ExecutionPolicy Bypass -File .\install.ps1
#
# The official package (@@PACKAGE@@) is checked against its SHA-256, then
# installed unmodified (msiexec, silent; the ARM64 zip is copied to
# C:\Program Files\osquery and registered as the osqueryd service, as the MSI
# does). The client's settings go next to osqueryd and the service is
# restarted. Running it again upgrades or repairs the installation.
#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot

$Package = "@@PACKAGE@@"
$Sha256 = "@@SHA256@@"
$Root = Join-Path $env:ProgramFiles "osquery"
$Service = "osqueryd"

$actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $Package).Hash.ToLowerInvariant()
if ($actual -ne $Sha256) {
    throw "$Package does not match the official SHA-256: nothing installed."
}

if ($Package.EndsWith(".msi")) {
    $log = Join-Path $env:TEMP "v0cday-osquery-install.log"
    $arguments = @("/i", "`"$((Resolve-Path -LiteralPath $Package).Path)`"", "/qn", "/norestart", "/l*v", "`"$log`"")
    $msi = Start-Process -FilePath "msiexec.exe" -ArgumentList $arguments -Wait -PassThru
    if ($msi.ExitCode -ne 0 -and $msi.ExitCode -ne 3010) {
        throw "msiexec failed with code $($msi.ExitCode) (log: $log)"
    }
} else {
    if (Get-Service -Name $Service -ErrorAction SilentlyContinue) {
        Stop-Service -Name $Service -Force -ErrorAction SilentlyContinue
    }
    $unpacked = Join-Path $env:TEMP ("v0cday-osquery-" + [guid]::NewGuid().ToString("N"))
    Expand-Archive -LiteralPath $Package -DestinationPath $unpacked
    $source = Get-ChildItem -LiteralPath $unpacked -Directory | Select-Object -First 1
    $files = Join-Path $source.FullName "Program Files\osquery"
    New-Item -ItemType Directory -Force -Path $Root | Out-Null
    Copy-Item -Path (Join-Path $files "*") -Destination $Root -Recurse -Force
    Remove-Item -LiteralPath $unpacked -Recurse -Force
    if (-not (Get-Service -Name $Service -ErrorAction SilentlyContinue)) {
        $binary = "`"$(Join-Path $Root 'osqueryd\osqueryd.exe')`" --flagfile=`"$(Join-Path $Root 'osquery.flags')`""
        New-Service -Name $Service -BinaryPathName $binary -DisplayName $Service `
            -Description "osquery daemon service" -StartupType Automatic | Out-Null
    }
}

Copy-Item -LiteralPath "osquery.flags" -Destination (Join-Path $Root "osquery.flags") -Force
$secret = Join-Path $Root "enroll_secret"
Copy-Item -LiteralPath "enroll_secret" -Destination $secret -Force
# Only SYSTEM (S-1-5-18) and the Administrators (S-1-5-32-544) read the secret.
& icacls.exe $secret /inheritance:r /grant:r "*S-1-5-18:(F)" "*S-1-5-32-544:(F)" | Out-Null
if (Test-Path -LiteralPath "v0cday-ca.pem") {
    New-Item -ItemType Directory -Force -Path (Join-Path $Root "certs") | Out-Null
    Copy-Item -LiteralPath "v0cday-ca.pem" -Destination (Join-Path $Root "certs\v0cday-ca.pem") -Force
}

Set-Service -Name $Service -StartupType Automatic
Restart-Service -Name $Service -Force
Write-Host "osquery @@VERSION@@ installed for @@CLIENT@@: the device enrolls within a minute."
