param([Parameter(Mandatory)][string]$Result, [Parameter(Mandatory)][string]$CAConfig)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot Enrollment.ps1)
$checks = @()
try
{
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    if ($identity -ne 'CTBRANCH\ctcatalog' -or $env:COMPUTERNAME -ne 'CT-CHILD')
    {
        throw 'The cross-domain enrollment must run as the standard branch fixture account on CT-CHILD.'
    }
    foreach ($id in 'DirectoryMetadataTest','1.3.6.1.4.1.32473.70.11')
    {
        $request = Request-LabCertificate $id 'CN=BR-42' -CAConfig $CAConfig
        if ($request.Disposition -ne 3) { throw "Request $($request.Id) returned $($request.Message)" }
        $cert = $request.Certificate
        try
        {
            $subject = $cert.SubjectName.Decode('UseNewLines') -split '\r?\n'
            $extension = $cert.Extensions['1.3.6.1.4.1.32473.1.1']
            $valid = $subject -contains 'OU=Engineering' -and $subject -contains 'O=Lab Metadata' -and
                !$cert.Extensions['1.3.6.1.4.1.32473.1.2'] -and
                $extension -and [BitConverter]::ToString($extension.RawData) -eq '0C-05-42-52-2F-34-32' -and
                ($cert.NotAfter.ToUniversalTime() - $cert.NotBefore.ToUniversalTime()).TotalDays -eq 90
            if (!$valid) { throw "Unexpected signed values for $identity in request $($request.Id)." }
            $checks += [pscustomobject]@{
                Template = $id
                Request = $request.Id
                Thumbprint = $cert.Thumbprint
                OrgUnit = ($subject -like 'OU=*').Substring(3)
                Organization = ($subject -like 'O=*').Substring(2)
                EmployeeId = [Text.Encoding]::UTF8.GetString($extension.RawData, 2, $extension.RawData.Length - 2)
                Days = ($cert.NotAfter.ToUniversalTime() - $cert.NotBefore.ToUniversalTime()).TotalDays
            }
        }
        finally { $cert.Dispose() }
    }
    $review = Request-LabCertificate DirectoryMetadataTest 'CN=BR-42, T=Branch Review' -CAConfig $CAConfig
    if ($review.Disposition -ne 3) { throw "Review request $($review.Id) returned $($review.Message)" }
    try
    {
        $label = $review.Certificate.Extensions['1.3.6.1.4.1.32473.1.2']
        $expected = [Text.Encoding]::UTF8.GetBytes('DirectoryMetadataTest')
        $encoded = '0C-' + $expected.Length.ToString('X2') + '-' + [BitConverter]::ToString($expected)
        if (!$label -or [BitConverter]::ToString($label.RawData) -ne $encoded -or
            $review.Certificate.Extensions['1.3.6.1.4.1.32473.1.1'])
        {
            throw 'Changing the request title did not switch the signed rule output.'
        }
    }
    finally { $review.Certificate.Dispose() }
    $denied = foreach ($value in 'LookupMissing','LookupDuplicate','LookupOther')
    {
        $r = Request-LabCertificate DirectoryMetadataTest "CN=$value" -CAConfig $CAConfig
        if ($r.Disposition -ne 2 -or $r.Status -ne -2146877423) { throw "Lookup case $value returned $($r.Message)" }
        $r.Id
    }
    $outcome = @{ Passed=$true; Certificates=$checks; DeniedLookups=$denied; ReviewRequest=$review.Id }
}
catch { $outcome = @{ Passed=$false; Error=$_.Exception.Message } }
[IO.File]::WriteAllText($Result, ($outcome | ConvertTo-Json -Depth 4))
if (!$outcome.Passed) { exit 1 }
