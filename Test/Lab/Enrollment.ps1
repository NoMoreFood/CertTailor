function Get-LabCAKey
{
    $configuration = Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'
    $name = $configuration.GetValue('Active')
    if (!$name) { throw 'No CA is configured on the lab guest.' }
    Get-Item -LiteralPath (Join-Path $configuration.PSPath $name)
}

# Create a fresh software key for the lab request and check the CA signature and the returned public key.
function Request-LabCertificate([string]$Template, [string]$Subject = 'CN=Lab Enrollment', [string]$CAConfig,
    [ValidateSet('RSA','ML-DSA:44','ML-DSA:65','ML-DSA:87')][string]$KeyAlgorithm = 'RSA', [object[]]$Extensions)
{
    if (!$CAConfig)
    {
        $CAConfig = "$env:COMPUTERNAME\$((Get-LabCAKey).PSChildName)"
    }
    $key = New-Object -ComObject X509Enrollment.CX509PrivateKey
    $client = $null
    $certificate = $null
    try
    {
        # CertEnroll uses the parameter set's fixed key size and signs ML-DSA requests without a separate hash.
        $key.ProviderName = 'Microsoft Software Key Storage Provider'
        $key.Silent = $true
        $key.AlgorithmName = $KeyAlgorithm
        $hashName = 'NoHash'
        if ($KeyAlgorithm -eq 'RSA')
        {
            $key.Length = 2048
            $hashName = 'SHA256'
        }
        $key.Create()
        $hash = New-Object -ComObject X509Enrollment.CObjectId
        $hash.InitializeFromAlgorithmName(1, 0, 0, $hashName)
        $dn = New-Object -ComObject X509Enrollment.CX500DistinguishedName
        $dn.Encode($Subject, 0)
        $csr = New-Object -ComObject X509Enrollment.CX509CertificateRequestPkcs10
        $csr.InitializeFromPrivateKey(1, $key, '')
        $csr.Subject = $dn
        $csr.HashAlgorithm = $hash
        foreach ($extension in $Extensions) { $csr.X509Extensions.Add($extension) }
        $csr.Encode()
        $client = New-Object -ComObject CertificateAuthority.Request
        $attributes = if ($Template) { "CertificateTemplate:$Template" } else { '' }
        $disposition = $client.Submit(0x101, $csr.RawData(1), $attributes, $CAConfig)
        if ($disposition -eq 3)
        {
            $certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new(
                [Convert]::FromBase64String($client.GetCertificate(1)))
            $chain = [Security.Cryptography.X509Certificates.X509Chain]::new()
            try
            {
                $chain.ChainPolicy.RevocationMode = 'NoCheck'
                if (-not $chain.Build($certificate))
                {
                    $reason = $chain.ChainStatus.Status -join ', '
                    throw "Certificate chain validation failed for request $($client.GetRequestId()) ($reason)."
                }
                $publicKey = $key.ExportPublicKey()
                $issuedKey = [Convert]::ToBase64String($certificate.GetPublicKey())
                if ($certificate.GetKeyAlgorithm() -ne $publicKey.Algorithm.Value -or
                    $issuedKey -cne $publicKey.EncodedKey(0x40000001)) # Base64 without line breaks
                {
                    throw "The issued public key differs from the requested $KeyAlgorithm key."
                }
            }
            finally { $chain.Dispose() }
        }
        [pscustomobject]@{
            Id = $client.GetRequestId()
            Disposition = $disposition
            Status = $client.GetLastStatus()
            Message = $client.GetDispositionMessage()
            Certificate = $certificate
        }
    }
    catch
    {
        if ($certificate) { $certificate.Dispose() }
        throw
    }
    finally
    {
        if ($key.Opened) { $key.Delete() }
        if ($client) { $null = [Runtime.InteropServices.Marshal]::ReleaseComObject($client) }
    }
}

function Restart-LabCA([string]$CAConfig)
{
    Restart-Service CertSvc -ErrorAction Stop
    $until = [datetime]::UtcNow.AddSeconds(45)
    do
    {
        & certutil.exe -config $CAConfig -ping *> $null
        if ($LASTEXITCODE -eq 0) { return }
        Start-Sleep -Milliseconds 300
    } while ([datetime]::UtcNow -lt $until)
    throw 'The lab CA did not accept RPC requests.'
}

function Assert-Lab([bool]$Condition, [string]$Name)
{
    if (-not $Condition) { throw "Failed $Name" }
    "PASS $Name"
}

function Get-LabOperation([string]$Provider, [int[]]$Codes, [datetime]$Since)
{
    # Classic Application event timestamps can round down to the start of the second.
    $query = @{LogName='Application'; ProviderName=$Provider; Id=$Codes; StartTime=$Since.AddSeconds(-1)}
    foreach ($entry in Get-WinEvent -FilterHashtable $query -ErrorAction SilentlyContinue)
    {
        $text = [string]$entry.Properties[0].Value
        $row = [ordered]@{Code=$entry.Id; Record=$entry.RecordId; Text=$text}
        foreach ($line in $text.Split([char]10))
        {
            $pair = $line.TrimEnd([char]13) -split '=',2
            if ($pair.Count -eq 2 -and $pair[0] -cmatch '^[A-Z][A-Za-z0-9]+$') { $row[$pair[0]] = $pair[1] }
        }
        [pscustomobject]$row
    }
}
