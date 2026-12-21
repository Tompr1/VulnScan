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
