# Installs osquery for @@CLIENT@@ (v0cday) and connects it to the platform.
# Run from an elevated PowerShell in this folder:
#   powershell -ExecutionPolicy Bypass -File .\install.ps1
#
# The official package (@@PACKAGE@@) is checked against its SHA-256, then
# installed unmodified (msiexec, silent; the ARM64 zip is copied to
# C:\Program Files\osquery and registered as the osqueryd service, as the MSI
# does). The client's settings go next to osqueryd and the service is
# restarted. Running it again upgrades or repairs the installation.
#
# osquery-update.ps1 is installed next to it and run every 5 minutes: it only updates
# osquery, and only if the client's administrators choose automatic updates.
# To do without it: Disable-ScheduledTask -TaskName "v0cday osquery update"
#
# To remove everything, from an elevated PowerShell:
#   powershell -ExecutionPolicy Bypass -File "C:\Program Files\v0cday\osquery-updater\osquery-uninstall.ps1"
#Requires -RunAsAdministrator
$ErrorActionPreference = "Stop"
Set-Location -LiteralPath $PSScriptRoot

$Package = "@@PACKAGE@@"
$Sha256 = "@@SHA256@@"
$Root = Join-Path $env:ProgramFiles "osquery"
$Service = "osqueryd"
$UpdaterDir = Join-Path $env:ProgramFiles "v0cday\osquery-updater"
$Task = "v0cday osquery update"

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

# Before osquery restarts: its first inventory already reports the updater.
New-Item -ItemType Directory -Force -Path $UpdaterDir | Out-Null
$updater = Join-Path $UpdaterDir "osquery-update.ps1"
Copy-Item -LiteralPath "osquery-update.ps1" -Destination $updater -Force
Copy-Item -LiteralPath "osquery-uninstall.ps1" -Destination (Join-Path $UpdaterDir "osquery-uninstall.ps1") -Force
$powershell = Join-Path $env:SystemRoot "System32\WindowsPowerShell\v1.0\powershell.exe"
& $powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $updater -Prepare
if ($LASTEXITCODE -ne 0) { throw "The update program could not be set up (code $LASTEXITCODE)" }

Set-Service -Name $Service -StartupType Automatic
Restart-Service -Name $Service -Force

$action = New-ScheduledTaskAction -Execute $powershell `
    -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$updater`""
# Windows Server 2012 R2 refuses an interval without a duration, newer versions
# refuse an unlimited one ([TimeSpan]::MaxValue): ten years suits them all.
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) -RandomDelay (New-TimeSpan -Minutes 3) `
    -RepetitionInterval (New-TimeSpan -Minutes 5) -RepetitionDuration (New-TimeSpan -Days 3650)
$options = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 45)
$account = New-ScheduledTaskPrincipal -UserId "S-1-5-18" -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName $Task -Action $action -Trigger $trigger -Settings $options -Principal $account `
    -Description "Updates osquery when the client's administrators choose automatic updates" -Force | Out-Null
Write-Host "osquery @@VERSION@@ installed for @@CLIENT@@: the device enrolls within a minute."
