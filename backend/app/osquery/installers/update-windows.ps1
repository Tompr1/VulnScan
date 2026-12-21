# Keeps osquery up to date for @@CLIENT@@ (v0cday). Run every hour as SYSTEM by
# the scheduled task the installer creates; does nothing unless this client's
# administrators chose automatic updates and a newer version.
#
# The platform answers with a version number and a SHA-256, never a command.
# This program downloads that version's official package from the platform,
# checks the SHA-256, then the Authenticode signature of osquery's publisher,
# refuses an older version than the one installed, and installs it. The
# client's settings are kept.
#
# Its state is the names of the empty files in "status", which osquery reports
# with the inventory.
#   osquery-update.ps1 -Prepare   creates that folder and the device's key
#   osquery-update.ps1            one visit
param([switch]$Prepare)
$ErrorActionPreference = "Stop"

$Url = "@@UPDATE_URL@@"
$Platform = "@@PLATFORM@@"
$Publisher = "OSQUERY a Series of LF Projects, LLC"
$Service = "osqueryd"
$Root = Join-Path $env:ProgramFiles "osquery"
$State = Join-Path $env:ProgramFiles "v0cday\osquery-updater"
$Status = Join-Path $State "status"
$Work = Join-Path $State "work"
$Osqueryd = Join-Path $Root "osqueryd\osqueryd.exe"
$Ca = Join-Path $Root "certs\v0cday-ca.pem"
$Settings = @("osquery.flags", "enroll_secret", "certs\v0cday-ca.pem")

# Report <check|update> <result> <version>: one file, its date is the event's.
function Report([string]$Kind, [string]$Result, [string]$Version) {
    Get-ChildItem -LiteralPath $Status -File | Where-Object { $_.Name.StartsWith("${Kind}_") } | Remove-Item -Force
    New-Item -ItemType File -Force -Path (Join-Path $Status "${Kind}_${Result}_${Version}_$Platform") | Out-Null
}

function Initialize-State {
    New-Item -ItemType Directory -Force -Path $Status | Out-Null
    # Only SYSTEM (S-1-5-18) and the Administrators (S-1-5-32-544).
    & icacls.exe $State /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)(F)" "*S-1-5-32-544:(OI)(CI)(F)" | Out-Null
    if (-not (Get-Key)) {
        $bytes = New-Object byte[] 32
        $random = [System.Security.Cryptography.RandomNumberGenerator]::Create()
        $random.GetBytes($bytes)
        $key = -join ($bytes | ForEach-Object { $_.ToString("x2") })
        New-Item -ItemType File -Path (Join-Path $Status "key_$key") | Out-Null
    }
}

function Get-Key {
    Get-ChildItem -LiteralPath $Status -File | Where-Object { $_.Name -cmatch "^key_[0-9a-f]{64}$" } |
        Select-Object -First 1 | ForEach-Object { $_.Name.Substring(4) }
}

# The version installed, "unknown" when it cannot be read.
function Get-InstalledVersion {
    try {
        $said = (& $Osqueryd --version | Out-String)
        if ($said -match "osqueryd(?:\.exe)? version (\d+\.\d+\.\d+)") { return $Matches[1] }
    } catch { }
    return "unknown"
}

# The platform's certificate against its own CA, when the installer brought
# one: Windows does not know that CA.
function Initialize-Trust {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    if (-not (Test-Path -LiteralPath $Ca)) { return $false }
    if (-not ("V0cdayTrust" -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

public static class V0cdayTrust
{
    public static X509Certificate2 Root;
    public static string Host;

    public static bool Check(object sender, X509Certificate certificate, X509Chain sent, SslPolicyErrors errors)
    {
        if (certificate == null || Root == null) return false;
        X509Certificate2 leaf = new X509Certificate2(certificate);
        if ((errors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0 && !NamesAddress(leaf)) return false;
        X509Chain chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
        chain.ChainPolicy.ExtraStore.Add(Root);
        if (sent != null)
            foreach (X509ChainElement element in sent.ChainElements) chain.ChainPolicy.ExtraStore.Add(element.Certificate);
        if (!chain.Build(leaf) || chain.ChainElements.Count < 2) return false;
        byte[] top = chain.ChainElements[chain.ChainElements.Count - 1].Certificate.RawData;
        return Convert.ToBase64String(top) == Convert.ToBase64String(Root.RawData);
    }

    // Older versions of Windows do not match an IP address with the certificate's.
    static bool NamesAddress(X509Certificate2 leaf)
    {
        IPAddress address;
        if (!IPAddress.TryParse(Host, out address)) return false;
        byte[] wanted = address.GetAddressBytes();
        X509Extension names = leaf.Extensions["2.5.29.17"];
        if (names == null) return false;
        byte[] raw = names.RawData;
        int at = Skip(raw, 0);  // the SEQUENCE holding the names
        while (at >= 0 && at + 2 <= raw.Length)
        {
            int start = Skip(raw, at);
            int length = start < 0 ? -1 : Length(raw, at);
            if (length < 0 || start + length > raw.Length) return false;
            if (raw[at] == 0x87 && length == wanted.Length)
            {
                bool same = true;
                for (int i = 0; i < length; i++) if (raw[start + i] != wanted[i]) same = false;
                if (same) return true;
            }
            at = start + length;
        }
        return false;
    }

    // Where the value of the DER element at "at" starts, and its length.
    static int Skip(byte[] raw, int at)
    {
        if (at + 2 > raw.Length) return -1;
        int first = raw[at + 1];
        return first < 0x80 ? at + 2 : at + 2 + (first & 0x7F);
    }

    static int Length(byte[] raw, int at)
    {
        int first = raw[at + 1];
        if (first < 0x80) return first;
        int count = first & 0x7F, length = 0;
        if (count > 3 || at + 2 + count > raw.Length) return -1;
        for (int i = 0; i < count; i++) length = (length << 8) | raw[at + 2 + i];
        return length;
    }

    public static RemoteCertificateValidationCallback Callback() { return new RemoteCertificateValidationCallback(Check); }
}
'@
    }
    [V0cdayTrust]::Root = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList $Ca
    [V0cdayTrust]::Host = ([Uri]$Url).Host
    return $true
}

# Posts a JSON body; the answer goes to a file.
function Receive([string]$Path, [hashtable]$Body, [string]$Output) {
    $request = [Net.WebRequest]::Create("$Url$Path")
    $request.Method = "POST"
    $request.ContentType = "application/json"
    $request.AllowAutoRedirect = $false
    $request.Timeout = 60000
    $request.ReadWriteTimeout = 300000
    if ($OwnCa) { $request.ServerCertificateValidationCallback = [V0cdayTrust]::Callback() }
    $bytes = [Text.Encoding]::UTF8.GetBytes(($Body | ConvertTo-Json -Compress))
    $request.ContentLength = $bytes.Length
    $stream = $request.GetRequestStream()
    $stream.Write($bytes, 0, $bytes.Length)
    $stream.Close()
    $response = $request.GetResponse()
    try {
        if ([int]$response.StatusCode -ne 200) { throw "HTTP $([int]$response.StatusCode)" }
        $file = [IO.File]::Create($Output)
        try { $response.GetResponseStream().CopyTo($file) } finally { $file.Close() }
    } finally { $response.Close() }
}

function Test-Publisher([string]$File) {
    $signature = Get-AuthenticodeSignature -LiteralPath $File
    if ("$($signature.Status)" -ne "Valid" -or -not $signature.SignerCertificate) { return $false }
    $name = $signature.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
    return $name -eq $Publisher
}

function Install-Msi([string]$Package) {
    $log = Join-Path $State "msi.log"
    $arguments = @("/i", "`"$Package`"", "/qn", "/norestart", "/l*v", "`"$log`"")
    $msi = Start-Process -FilePath "msiexec.exe" -ArgumentList $arguments -Wait -PassThru
    if ($msi.ExitCode -ne 0 -and $msi.ExitCode -ne 3010) { throw "msiexec failed with code $($msi.ExitCode) (log: $log)" }
}

function Install-Files([string]$Files) {
    Stop-Service -Name $Service -Force
    Copy-Item -Path (Join-Path $Files "*") -Destination $Root -Recurse -Force
}

function Restore-Settings {
    foreach ($name in $Settings) {
        $kept = Join-Path $Work ("kept\" + $name)
        if (Test-Path -LiteralPath $kept) {
            $target = Join-Path $Root $name
            New-Item -ItemType Directory -Force -Path (Split-Path -Parent $target) | Out-Null
            Copy-Item -LiteralPath $kept -Destination $target -Force
        }
    }
    $secret = Join-Path $Root "enroll_secret"
    if (Test-Path -LiteralPath $secret) {
        & icacls.exe $secret /inheritance:r /grant:r "*S-1-5-18:(F)" "*S-1-5-32-544:(F)" | Out-Null
    }
}

function Save-Settings {
    foreach ($name in $Settings) {
        $source = Join-Path $Root $name
        if (Test-Path -LiteralPath $source) {
            $kept = Join-Path $Work ("kept\" + $name)
            New-Item -ItemType Directory -Force -Path (Split-Path -Parent $kept) | Out-Null
            Copy-Item -LiteralPath $source -Destination $kept -Force
        }
    }
}

# Still there ten seconds after its start.
function Test-Running {
    Start-Sleep -Seconds 10
    $found = Get-Service -Name $Service -ErrorAction SilentlyContinue
    return ($null -ne $found) -and ("$($found.Status)" -eq "Running")
}

function Update-Osquery([string]$Version, [string]$Sha256, [string]$Key, [string]$Installed) {
    $step = "download"
    try {
        Write-Output "Updating osquery $Installed to $Version"
        $zip = $Platform -eq "windows-arm64"
        $package = Join-Path $Work ("osquery-$Version." + $(if ($zip) { "zip" } else { "msi" }))
        Receive "/package" @{ key = $Key; platform = $Platform; installed = $Installed; version = $Version } $package
        $step = "digest"
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $package).Hash -ne $Sha256) { throw "the package does not match its SHA-256" }
        $step = "signature"
        if ($zip) {
            # The archive is not signed, the programs in it are.
            $unpacked = Join-Path $Work "unpacked"
            Expand-Archive -LiteralPath $package -DestinationPath $unpacked
            $programs = @(Get-ChildItem -LiteralPath $unpacked -Recurse -File | Where-Object { $_.Extension -eq ".exe" })
            $daemon = $programs | Where-Object { $_.Name -eq "osqueryd.exe" } | Select-Object -First 1
            if (-not $daemon) { throw "the package holds no osqueryd.exe" }
            foreach ($program in $programs) {
                if (-not (Test-Publisher $program.FullName)) { throw "$($program.Name) is not signed by osquery" }
            }
            $files = Split-Path -Parent (Split-Path -Parent $daemon.FullName)
        } elseif (-not (Test-Publisher $package)) { throw "the package is not signed by osquery" }
        $step = "install"
        Save-Settings
        try {
            if ($zip) { Install-Files $files } else { Install-Msi $package }
        } finally {
            # Whatever happened, the device keeps its settings and an agent.
            Restore-Settings
            Restart-Service -Name $Service -Force -ErrorAction SilentlyContinue
        }
        if ((Get-InstalledVersion) -ne $Version) { throw "osquery is still $(Get-InstalledVersion)" }
        $step = "start"
        if (-not (Test-Running)) { throw "osquery $Version is installed but does not run" }
    } catch {
        Report "update" $step $Version
        Write-Output "Update to osquery $Version failed ($step): $($_.Exception.Message)"
        return
    }
    Report "update" "updated" $Version
    Write-Output "osquery $Version installed"
}

function Invoke-Visit {
    # osquery was removed from this device: never bring it back. Lost in an
    # update that failed, the platform must know: this call tells it.
    if (-not (Test-Path -LiteralPath $Osqueryd)) {
        Write-Output "osquery is not installed"
        if (-not (Get-ChildItem -LiteralPath $Status -File | Where-Object { $_.Name.StartsWith("update_install_") })) { return }
    }
    if (Test-Path -LiteralPath $Work) { Remove-Item -LiteralPath $Work -Recurse -Force }
    New-Item -ItemType Directory -Path $Work | Out-Null
    try {
        $key = Get-Key
        $installed = Get-InstalledVersion
        $answerFile = Join-Path $Work "answer"
        try { Receive "" @{ key = $key; platform = $Platform; installed = $installed } $answerFile }
        catch {
            Report "check" "no-contact" $installed
            Write-Output "The platform did not answer: $($_.Exception.Message)"
            return
        }
        $answer = @{}
        foreach ($line in [IO.File]::ReadAllLines($answerFile)) {
            if ($line -cmatch "^(action|version|sha256|retry)=([0-9a-z.]{1,64})$") { $answer[$Matches[1]] = $Matches[2] }
        }
        if ($answer["action"] -ceq "none") { Report "check" "ok" $installed; return }
        if ($answer["action"] -cne "update" -or $answer["version"] -notmatch "^\d{1,6}\.\d{1,6}\.\d{1,6}$" -or
            $answer["sha256"] -cnotmatch "^[0-9a-f]{64}$" -or $installed -eq "unknown" -or
            [version]$answer["version"] -le [version]$installed) {
            Report "check" "bad-answer" $installed
            Write-Output "The platform's answer makes no sense: nothing done"
            return
        }
        Report "check" "ok" $installed
        # A version that failed is tried again a day later, unless an administrator asks.
        $version = $answer["version"]
        $recent = Get-ChildItem -LiteralPath $Status -File | Where-Object {
            $_.Name.StartsWith("update_") -and $_.Name.Contains("_${version}_") -and
            -not $_.Name.StartsWith("update_updated_") -and $_.LastWriteTimeUtc -gt [DateTime]::UtcNow.AddHours(-23)
        }
        if ($recent -and $answer["retry"] -cne "yes") { Write-Output "osquery $version failed less than a day ago: waiting"; return }
        Update-Osquery $version $answer["sha256"] $key $installed
    } finally { Remove-Item -LiteralPath $Work -Recurse -Force -ErrorAction SilentlyContinue }
}

Initialize-State
if (-not $Prepare) {
    $OwnCa = Initialize-Trust
    Invoke-Visit
}
