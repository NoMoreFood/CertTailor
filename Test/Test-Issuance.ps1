[CmdletBinding()]
param([string]$CAConfig, [string]$Template = 'User',
    [ValidateSet('RSA','ML-DSA:44','ML-DSA:65','ML-DSA:87')][string]$KeyAlgorithm = 'RSA',
    [string]$IssuerSignatureOid, [switch]$VerifyExit)

$ErrorActionPreference = 'Stop'
if (-not $CAConfig)
{
    throw 'Supply the test CA as -CAConfig SERVER\CAName.'
}

# Run under a test user with department Engineering, employeeID CT-42 and a populated mail attribute.
# Assign the example rules to the selected template. ML-DSA requires a matching signature-only CNG template.
# VerifyExit also requires the example exit action on this template and read access to the CA's Application log.
. (Join-Path $PSScriptRoot 'Lab\Enrollment.ps1')
$started = Get-Date
$request = Request-LabCertificate -Template $Template -Subject 'CN=Enrollment Test' `
    -CAConfig $CAConfig -KeyAlgorithm $KeyAlgorithm
if ($request.Disposition -ne 3)
{
    throw "Request $($request.Id) returned $($request.Disposition). $($request.Message)"
}

$cert = $request.Certificate
try
{
    $signature = $cert.SignatureAlgorithm.Value
    if ($IssuerSignatureOid -and $signature -ne $IssuerSignatureOid)
    {
        throw "Expected issuer signature OID $IssuerSignatureOid, received $signature."
    }
    $rdns = $cert.SubjectName.Decode('UseNewLines') -split '\r?\n'
    if ($rdns -notcontains 'OU=Engineering' -or $rdns -notcontains 'O=Example Company')
    {
        throw "Unexpected issued subject. $($cert.Subject)"
    }
    if (($cert.NotAfter.ToUniversalTime() - $cert.NotBefore.ToUniversalTime()).TotalDays -ne 90)
    {
        throw 'The example validity cap was not applied.'
    }
    $employeeId = $cert.Extensions['1.3.6.1.4.1.32473.1.1']
    if (-not $employeeId -or [BitConverter]::ToString($employeeId.RawData) -ne '0C-05-43-54-2D-34-32')
    {
        throw 'The signed certificate does not contain the expected DER-encoded employee ID.'
    }
    if ($VerifyExit)
    {
        $server = $CAConfig.Split('\')[0]
        $filter = @{ LogName='Application'; ProviderName='CertTailorExit'; Id=210
            StartTime=$started.AddMinutes(-5) }
        $deadline = [datetime]::UtcNow.AddSeconds(90)
        do
        {
            try { $records = Get-WinEvent -ComputerName $server -FilterHashtable $filter -ErrorAction Stop }
            catch
            {
                if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound,*') { throw }
                $records = @()
            }
            $delivery = $records | ForEach-Object { $_.Properties[0].Value | ConvertFrom-Json } |
                Where-Object { $_.Event -eq 'Issued' -and $_.RequestId -eq $request.Id -and
                    $_.Thumbprint -ceq $cert.Thumbprint } | Select-Object -First 1
            if ($delivery) { break }
            Start-Sleep -Milliseconds 500
        } while ([datetime]::UtcNow -lt $deadline)
        if (!$delivery) { throw "Could not verify exit delivery for request $($request.Id) on $server." }
    }
    'Verified request {0}, certificate {1}, key {2}, signature OID {3}.' -f
        $request.Id, $cert.SerialNumber, $KeyAlgorithm, $signature
}
finally { $cert.Dispose() }
