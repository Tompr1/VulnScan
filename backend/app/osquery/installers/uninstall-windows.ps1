# Removes osquery and everything v0cday put on this machine for @@CLIENT@@:
# the osquery package, its settings, its data and logs, the enrollment secret,
# the update program with its key and its scheduled task. Then tells the
# platform, which shows the device as uninstalled.
#
# Run from an elevated PowerShell:
#   powershell -ExecutionPolicy Bypass -File .\osquery-uninstall.ps1
#
# An osquery connected to something else than this client's platform is left
# alone, unless -Force is given. Running it again is harmless.
#Requires -RunAsAdministrator
param([switch]$Force)
$ErrorActionPreference = "Stop"
# This script may be deleting the folder it was started from.
Set-Location -LiteralPath $env:SystemRoot

$Url = "@@UPDATE_URL@@"
$Enroll = "@@ENROLL_PATH@@"
$Service = "osqueryd"
$Task = "v0cday osquery update"
$Root = Join-Path $env:ProgramFiles "osquery"
$Vendor = Join-Path $env:ProgramFiles "v0cday"
$Program = Join-Path $Vendor "osquery-updater"
$Uninstaller = Join-Path $Vendor "osquery-uninstall.exe"
$Listed = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
$Work = Join-Path $env:SystemRoot ("Temp\v0cday-" + [guid]::NewGuid().ToString("N"))
$Ca = Join-Path $Work "v0cday-ca.pem"

@@INCLUDE calls-windows.ps1@@

# Whether this machine's osquery is the one v0cday installed for this client.
function Test-Ours {
    $flags = Join-Path $Root "osquery.flags"
    if (Test-Path -LiteralPath $flags) {
        return @(Get-Content -LiteralPath $flags | Where-Object { $_.Trim() -ceq "--enroll_tls_endpoint=$Enroll" }).Count -gt 0
    }
    return (Test-Path -LiteralPath $Program) -or -not (Test-Path -LiteralPath (Join-Path $Root "osqueryd\osqueryd.exe"))
}

# No new visit of the update program; one that is installing something ends first.
function Stop-Updates {
    if (-not (Get-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue)) { return }
    Disable-ScheduledTask -TaskName $Task | Out-Null
    $until = (Get-Date).AddMinutes(10)
    while ("$((Get-ScheduledTask -TaskName $Task).State)" -eq "Running" -and (Get-Date) -lt $until) { Start-Sleep -Seconds 5 }
    # Disabled, a task that still runs no longer says "Running" on every version of Windows.
    while ((Test-Path -LiteralPath (Join-Path $Program "work")) -and (Get-Date) -lt $until) {
        if (-not (Test-UpdateProcess)) { break }
        Start-Sleep -Seconds 5
    }
    Unregister-ScheduledTask -TaskName $Task -Confirm:$false
}

function Test-UpdateProcess {
    return @(Get-CimInstance -ClassName Win32_Process -Filter "Name = 'powershell.exe'" |
        Where-Object { "$($_.CommandLine)".Contains("osquery-update.ps1") }).Count -gt 0
}

function Remove-Osquery {
    if (Get-Service -Name $Service -ErrorAction SilentlyContinue) {
        Stop-Service -Name $Service -Force -ErrorAction SilentlyContinue
    }
    # The MSI, when it was installed that way (the ARM64 zip is not).
    $products = @(Get-ChildItem -LiteralPath $Listed | Where-Object {
        $_.PSChildName -match "^\{[0-9A-Fa-f-]{36}\}$" -and $_.GetValue("DisplayName") -eq "osquery" -and $_.GetValue("WindowsInstaller") -eq 1
    })
    foreach ($product in $products) {
        $log = Join-Path $env:SystemRoot "Temp\v0cday-osquery-uninstall.log"
        $msi = Start-Process -FilePath "msiexec.exe" -ArgumentList @("/x", $product.PSChildName, "/qn", "/norestart", "/l*v", "`"$log`"") -Wait -PassThru
        # 1605: already gone. 3010: gone, some files at the next restart.
        if (@(0, 1605, 3010) -notcontains $msi.ExitCode) { throw "msiexec failed with code $($msi.ExitCode) (log: $log)" }
        Remove-Item -LiteralPath $log -Force -ErrorAction SilentlyContinue
    }
    if (Get-Service -Name $Service -ErrorAction SilentlyContinue) {
        & sc.exe delete $Service | Out-Null
    }
}

# A program that has just stopped may hold its files for a few seconds.
function Remove-Path([string]$Path) {
    foreach ($attempt in 1..10) {
        if (-not (Test-Path -LiteralPath $Path)) { return }
        try { Remove-Item -LiteralPath $Path -Recurse -Force; return } catch { Start-Sleep -Seconds 2 }
    }
}

if (-not (Test-Ours) -and -not $Force) {
    Write-Output "This machine's osquery is not connected to @@CLIENT@@ on this platform: nothing removed (-Force removes it all the same)."
    exit 3
}

New-Item -ItemType Directory -Path $Work | Out-Null
try {
    # Only SYSTEM (S-1-5-18) and the Administrators (S-1-5-32-544).
    & icacls.exe $Work /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)(F)" "*S-1-5-32-544:(OI)(CI)(F)" | Out-Null
    # Needed at the end, to tell the platform.
    $installedCa = Join-Path $Root "certs\v0cday-ca.pem"
    if (Test-Path -LiteralPath $installedCa) { Copy-Item -LiteralPath $installedCa -Destination $Ca }
    $key = $null
    $status = Join-Path $Program "status"
    if (Test-Path -LiteralPath $status) {
        $key = Get-ChildItem -LiteralPath $status -File | Where-Object { $_.Name -cmatch "^key_[0-9a-f]{64}$" } |
            Select-Object -First 1 | ForEach-Object { $_.Name.Substring(4) }
    }

    Write-Output "Removing osquery"
    Stop-Updates
    Remove-Osquery
    $paths = @($Root, $Program, $Uninstaller, (Join-Path $Vendor "osquery-setup"))
    foreach ($path in $paths) { Remove-Path $path }
    if ((Test-Path -LiteralPath $Vendor) -and -not (Get-ChildItem -LiteralPath $Vendor -Force)) { Remove-Path $Vendor }
    # The entry of the single-file installer in Windows' list of programs.
    Remove-Path (Join-Path $Listed "v0cday-osquery")

    $left = @($paths | Where-Object { Test-Path -LiteralPath $_ })
    if (Get-Service -Name $Service -ErrorAction SilentlyContinue) { $left += "the $Service service (gone after a restart)" }
    if ($left.Count -gt 0) {
        Write-Output "osquery was removed, but these could not be deleted:"
        $left | ForEach-Object { Write-Output "  $_" }
        exit 1
    }
    Write-Output "osquery and its settings were removed from this machine."

    $told = $false
    if ($key) {
        try {
            $OwnCa = Initialize-Trust
            $answer = Join-Path $Work "answer"
            Receive "/removed" @{ key = $key; by = "script" } $answer
            $told = @([IO.File]::ReadAllLines($answer)) -ccontains "known=yes"
        } catch { Write-Output "The platform did not answer: $($_.Exception.Message)" }
    }
    if ($told) { Write-Output "The platform knows: the device shows as uninstalled." }
    else { Write-Output "The platform could not be told: put the device in the trash in Settings > osquery agents." }
} finally {
    Remove-Item -LiteralPath $Work -Recurse -Force -ErrorAction SilentlyContinue
}
