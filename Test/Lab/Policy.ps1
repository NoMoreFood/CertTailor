param([Parameter(Mandatory)][string]$Release)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot Enrollment.ps1)
$started = Get-Date
if ($env:COMPUTERNAME -ne 'CT-CA' -or (Get-ADDomain -Server localhost).DNSRoot -ne 'ctlab.test')
{
    throw 'Run these issuance checks on the dedicated CertTailor validation CA.'
}
$caSettings = Get-LabCAKey
$ca = "$env:COMPUTERNAME\$($caSettings.PSChildName)"
$caKey = $caSettings.PSPath
$policyKey = "$caKey\PolicyModules\CertTailor.Policy"
if ((Get-Item "$caKey\PolicyModules").GetValue('Active') -ne 'CertTailor.Policy')
{
    throw 'CertTailor must be the active policy on the lab CA.'
}
$settings = Join-Path $env:ProgramFiles 'CertTailor\Rules.xml'
$original = [IO.File]::ReadAllBytes($settings)
$disposition = (Get-Item $policyKey).GetValue('RequestDisposition')
$rdns = (Get-Item $caKey).GetValue('SubjectTemplate')
$account = Get-ADUser -Identity Administrator -Server localhost -Properties url,otherTelephone,department,employeeID
$sample = [IO.File]::ReadAllText((Join-Path $Release 'Rules.example.xml'))
$oid = '1.3.6.1.4.1.32473.1'
$cn = (Get-ADRootDSE -Server localhost).configurationNamingContext
$filter = '(&(objectClass=pKICertificateTemplate)(cn=User))'
$userTemplate = Get-ADObject -Server localhost -SearchBase $cn -LDAPFilter $filter -Properties msPKI-Cert-Template-OID
$templateOid = $userTemplate.'msPKI-Cert-Template-OID'

function Set-LabRules([string]$Xml)
{
    $doc = [xml]$Xml
    $doc.DocumentElement.SetAttribute('useGlobalCatalog', $mode)
    $doc.Save($settings)
    Restart-LabCA $ca
}

try
{
    # Exercise the full transformation set, including a match found on a later AD range.
    $urls = [string[]](1..140 | ForEach-Object { 'https://range.example.test/' + $_.ToString('D4') })
    Set-ADUser $account -Server localhost -Department Engineering -EmployeeID CT-42 -Replace @{
        url = $urls
        otherTelephone = [string[]]@('111-1001', '111-1002')
    }
    Add-Type -AssemblyName System.DirectoryServices.Protocols
    $ldap = [DirectoryServices.Protocols.LdapConnection]::new('CT-CA.ctlab.test')
    try
    {
        $query = [DirectoryServices.Protocols.SearchRequest]::new($account.DistinguishedName, '(objectClass=*)',
            'Base', [string[]]@('url','uSNChanged','objectGUID'))
        $entry = $ldap.SendRequest($query).Entries[0]
        $attributes = $entry.Attributes
        $range = @($attributes.AttributeNames | Where-Object { $_ -match '^url;range=0-\d+$' })
        if ($range.Count -ne 1) { throw 'The test requires a ranged LDAP response.' }
        $next = 1 + [int]($range[0].Split('-')[1])
        $query.Attributes.Clear()
        $null = $query.Attributes.Add("url;range=$next-*")
        $more = $ldap.SendRequest($query).Entries[0].Attributes
        $tail = $more[@($more.AttributeNames)[0]][0]

        # A same-size edit between pages must never combine values from two revisions.
        $edited = $urls.Clone()
        $edited[0] += '-updated'
        Set-ADUser $account -Server localhost -Replace @{url=$edited}
        $assembly = [Reflection.Assembly]::LoadFrom((Join-Path $Release 'CertTailor.dll'))
        $reader = $assembly.GetType('CertTailor.DirectoryLookup').GetMethod('ReadRanges',
            [Reflection.BindingFlags]'NonPublic,Static')
        $rejected = $false
        try { $null = $reader.Invoke($null,@($ldap,$entry,'url')) }
        catch { $rejected = $_.Exception.GetBaseException() -is [IO.InvalidDataException] }
        Assert-Lab $rejected 'A same-size directory update invalidates an in-progress ranged read'
        Set-ADUser $account -Server localhost -Replace @{url=$urls}
    }
    finally { $ldap.Dispose() }

    $fields = [ordered]@{
        CommonName='Lab Common'; Country='US'; DeviceSerialNumber='LabSerial'; DomainComponent='labcomponent'
        EMail='rdn@example.test'; GivenName='LabGiven'; Initials='LQ'; Locality='LabLocal'
        Organization='Lab Organization'; OrgUnit='LabUnit'; State='LabState'; StreetAddress='Lab Street'
        SurName='LabSurname'; Title='LabTitle'; UnstructuredAddress='LabAddress'; UnstructuredName='LabName'
    }
    $caFields = $fields.Keys -replace '^OrgUnit$', 'OrganizationalUnit'
    Set-ItemProperty $caKey SubjectTemplate ([string[]](@($rdns) + $caFields | Select-Object -Unique))
    $subjects = ($fields.GetEnumerator() | ForEach-Object {
        '<Subject name="' + $_.Key + '" value="' + $_.Value + '"/>'
    }) -join ''
    foreach ($mode in 'false','true')
    {
        $label = if ($mode -eq 'true') { 'GC' } else { 'DC' }
        Set-ItemProperty $policyKey RequestDisposition 1
        Set-LabRules $sample
        & (Join-Path (Split-Path $PSScriptRoot) 'Test-Issuance.ps1') -CAConfig $ca | Out-Host
        Assert-Lab $true "$label signed sample, public key, chain, 90-day cap and employee ID"
        $r = Request-LabCertificate EFS
        Assert-Lab ($r.Disposition -eq 3 -and -not $r.Certificate.Extensions["$oid.1"]) "$label unassigned template"
        $r = Request-LabCertificate 'UnpublishedCertTailorLab'
        Assert-Lab ($r.Disposition -eq 2 -and $r.Status -eq -2146875392) "$label native unpublished template denial"
        $r = Request-LabCertificate DirectoryMetadataTest
        Assert-Lab ($r.Disposition -eq 2 -and $r.Status -eq -2146877422) "$label native template enrollment ACL"

        Set-ItemProperty $policyKey RequestDisposition 257
        Restart-LabCA $ca
        $pending = Request-LabCertificate User
        Assert-Lab ($pending.Disposition -eq 5) "$label native pending disposition"
        $audit = Get-LabOperation CertTailor 103 $started | Where-Object RequestId -eq $pending.Id
        Assert-Lab ($audit.Reason -eq 'WindowsPolicy' -and $audit.Submission -eq 'New') `
            "$label pending policy decision carries the CA request ID"
        $admin = New-Object -ComObject CertificateAuthority.Admin
        $client = New-Object -ComObject CertificateAuthority.Request
        try
        {
            $issued = $admin.ResubmitRequest($ca, $pending.Id)
            $retrieved = $client.RetrievePending($pending.Id, $ca)
            $cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new(
                [Convert]::FromBase64String($client.GetCertificate(1)))
            try
            {
                Assert-Lab ($issued -eq 3 -and $retrieved -eq 3 -and $cert.Extensions["$oid.1"]) "$label resubmission"
                $originalEku = $cert.Extensions['2.5.29.37']
                $originalUsages = @($originalEku.EnhancedKeyUsages | ForEach-Object Value)
            }
            finally { $cert.Dispose() }
        }
        finally
        {
            $null = [Runtime.InteropServices.Marshal]::ReleaseComObject($client)
            $null = [Runtime.InteropServices.Marshal]::ReleaseComObject($admin)
        }
        Set-ItemProperty $policyKey RequestDisposition 1
        $start = [datetime]::UtcNow.AddMinutes(-1).ToString('yyyy-MM-ddTHH:mm:ssZ')
        $end = [datetime]::UtcNow.AddDays(13).ToString('yyyy-MM-ddTHH:mm:ssZ')
        $long = 'L' * 130
        $now = [datetime]::UtcNow
        $hour = $now.ToString('yyyy-MM-ddTHH')
        $nextHour = $now.AddHours(1).ToString('yyyy-MM-ddTHH')
        $full = @"
<CertificateRules>
  <Rule name="Fields"><When attribute="url" equals="$tail"/>$subjects
    <SubjectAlternativeName critical="true"><Dns value="old.example.test"/></SubjectAlternativeName>
    <SubjectAlternativeName><Email attribute="mail"/><Upn attribute="userPrincipalName"/>
      <Uri value="https://one.example.test/"/><Ip value="192.0.2.10"/><Dns value="new.example.test"/>
    </SubjectAlternativeName>
    <AddSubjectAlternativeName><Dns value="NEW.example.test"/><Dns value="extra.example.test"/>
      <Dns value="discard.example.test"/></AddSubjectAlternativeName>
    <RemoveSubjectAlternativeName><Dns value="DISCARD.example.test"/></RemoveSubjectAlternativeName>
    <KeyUsage flags="DigitalSignature" operation="set" critical="true"/>
    <KeyUsage flags="DigitalSignature KeyEncipherment NonRepudiation" operation="add"/>
    <KeyUsage flags="NonRepudiation" operation="remove"/>
    <NotBefore value="$start"/><NotAfter value="$end"/><NotAfter attribute="accountExpires"/><MaxValidity days="90"/>
    <Extension oid="$oid.1" encoding="utf8" attribute="employeeID"/>
    <Extension oid="$oid.2" encoding="ia5" value="$long"/>
    <Extension oid="$oid.3" encoding="octets" attribute="objectGUID"/>
    <Extension oid="$oid.4" encoding="der" value="AgEB"/><Extension oid="$oid.5" encoding="octets" value="AAE="/>
    <RemoveExtension oid="$oid.5"/><RemoveExtension oid="$oid.6"/>
    <AddExtendedKeyUsage oid="$oid.10"/>
    <AddExtendedKeyUsage oid="$oid.18"/><RemoveExtendedKeyUsage oid="$oid.18"/>
    <Extension oid="2.5.29.32" encoding="der" critical="true"
      value="MDowOAYKKwYBBAGB/VkBDTAqMCgGCCsGAQUFBwIBFhxodHRwczovL3BraS5leGFtcGxlLnRlc3QvY3Bz"/>
    <ChangePolicyOid policy="issuance" operation="add" oid="$oid.13"/>
    <ChangePolicyOid policy="issuance" operation="add" oid="$oid.14"/>
    <ChangePolicyOid policy="issuance" operation="add" oid="$oid.15"/>
    <ChangePolicyOid policy="issuance" operation="remove" oid="$oid.15"/>
    <ChangePolicyOid policy="application" operation="add" oid="$oid.16"/>
    <ChangePolicyOid policy="application" operation="add" oid="$oid.17"/>
    <ChangePolicyOid policy="application" operation="remove" oid="$oid.17"/>
  </Rule>
  <Rule name="Override" match="any"><When attribute="department" equals="Finance"/>
    <When attribute="mail" endsWith="@ctlab.test"/><Subject name="OrgUnit" attribute="otherTelephone"/>
    <AddExtendedKeyUsage oid="$oid.11"/><AddExtendedKeyUsage oid="$oid.10"/>
  </Rule>
  <Rule name="Rebuild EKU">
    <RemoveExtension oid="2.5.29.37"/><AddExtendedKeyUsage oid="$oid.12"/>
  </Rule>
  <Rule name="Submission Clock" match="any">
    <When requestProperty="SubmittedWhen" startsWith="$hour"/>
    <When requestProperty="SubmittedWhen" startsWith="$nextHour"/>
    <Extension oid="$oid.7" encoding="utf8" value="UTC"/>
  </Rule>
  <Template id="$templateOid"><Apply rule="Fields"/><Apply rule="Override"/><Apply rule="Submission Clock"/></Template>
  <Template id="EFS"><Apply rule="Override"/><Apply rule="Fields"/><Apply rule="Rebuild EKU"/></Template>
</CertificateRules>
"@
        Set-LabRules $full
        $r = Request-LabCertificate EFS
        if ($r.Disposition -ne 3) { throw "$label subject issuance returned $($r.Message)" }
        $subject = $r.Certificate.SubjectName.Decode('UseNewLines')
        foreach ($entry in $fields.GetEnumerator())
        {
            if (!$subject.Contains($entry.Value)) { throw "$label missing signed subject $($entry.Key). $subject" }
        }
        Assert-Lab $true "$label all 16 configured subject fields and reversed rule order"
        $recreated = @($r.Certificate.Extensions['2.5.29.37'].EnhancedKeyUsages | ForEach-Object Value)
        Assert-Lab ($recreated.Count -eq 1 -and $recreated[0] -eq "$oid.12") "$label append after EKU removal"
        $r = Request-LabCertificate User
        if ($r.Disposition -ne 3) { throw "$label extended issuance returned $($r.Message)" }
        $cert = $r.Certificate
        $subject = $cert.SubjectName.Decode('UseNewLines')
        Assert-Lab ($subject.Contains('OU=111-1001') -and $subject.Contains('OU=111-1002')) `
            "$label multivalued subject, late LDAP range and template OID"
        $sn = $cert.Extensions['2.5.29.17']
        $text = $sn.Format($true)
        $names = 'ca-test@ctlab.test','administrator@ctlab.test','https://one.example.test/','192.0.2.10',
            'new.example.test'
        foreach ($value in $names)
        {
            if (!$text.Contains($value)) { throw "$label missing signed SAN $value." }
        }
        Assert-Lab ($sn.Critical -and !$text.Contains('old.example.test')) `
            "$label five SAN types, replacement and inherited criticality"
        Assert-Lab ($text.Contains('extra.example.test') -and !$text.Contains('discard.example.test') -and
            [regex]::Matches($text, '(?i)new\.example\.test').Count -eq 1) "$label SAN appends and targeted removal"
        $extensions = $cert.Extensions
        $ku = $extensions['2.5.29.15']
        $expectedFlags = [Security.Cryptography.X509Certificates.X509KeyUsageFlags]'DigitalSignature,KeyEncipherment'
        Assert-Lab ($ku.KeyUsages -eq $expectedFlags -and $ku.Critical) "$label set, add and remove key usage flags"
        $issuance = $extensions['2.5.29.32']
        $text = $issuance.Format($true)
        $application = $extensions['1.3.6.1.4.1.311.21.10'].Format($true)
        Assert-Lab ($issuance.Critical -and $text.Contains('https://pki.example.test/cps') -and
            [regex]::Matches($text, [regex]::Escape("$oid.13")).Count -eq 1 -and
            $text.Contains("$oid.14") -and !$text.Contains("$oid.15") -and
            $application.Contains("$oid.16") -and !$application.Contains("$oid.17")) `
            "$label issuance and application policy edits preserve qualifiers and criticality"
        $eku = $extensions['2.5.29.37']
        $usages = @($eku.EnhancedKeyUsages | ForEach-Object Value)
        $expectedUsages = ($originalUsages + @("$oid.10","$oid.11")) -join ','
        Assert-Lab ($originalUsages.Count -gt 0 -and ($usages -join ',') -eq $expectedUsages -and
            $eku.Critical -eq $originalEku.Critical) "$label ordered EKU appends, duplicate and inherited criticality"
        Assert-Lab ($extensions["$oid.7"] -and [BitConverter]::ToString($extensions["$oid.7"].RawData) -eq
            '0C-03-55-54-43') "$label request submission time matches UTC on a CA in a different time zone"
        $binary = '04-10-' + [BitConverter]::ToString($account.ObjectGUID.ToByteArray())
        Assert-Lab ([BitConverter]::ToString($extensions["$oid.1"].RawData) -eq '0C-05-43-54-2D-34-32' -and
            [BitConverter]::ToString($extensions["$oid.2"].RawData[0..2]) -eq '16-81-82' -and
            [BitConverter]::ToString($extensions["$oid.3"].RawData) -eq $binary -and
            [BitConverter]::ToString($extensions["$oid.4"].RawData) -eq '02-01-01') `
            "$label all four extension encodings and long DER lengths"
        Assert-Lab (!$extensions["$oid.5"] -and !$extensions["$oid.6"]) `
            "$label removal of present and absent extensions"
        Assert-Lab ($cert.NotBefore.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') -eq $start -and
            $cert.NotAfter.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') -eq $end) `
            "$label intersected UTC dates and nonexpiring account"
        $audit = @(Get-LabOperation CertTailor (102..108) $started | Where-Object RequestId -eq $r.Id)
        Assert-Lab ($audit.Code -contains 105 -and $audit.Code -contains 106 -and $audit.Code -contains 108 -and
            $audit.Field -contains 'Subject.OrgUnit' -and @($audit | Where-Object Matched -eq 'True').Count -and
            @($audit.VerificationId | Select-Object -Unique).Count -eq 1 -and
            !(($audit.Text -join ' ') -match '111-1001|old\.example\.test')) `
            "$label issued fields, directory inputs, rule results and validity share a value-free trace"
        # Raw certificate signing usage requires the same CA constraints as the typed action.
        Set-LabRules @'
<CertificateRules><Template id="User"><Rule>
  <Extension oid="2.5.29.15" encoding="der" value="AwICBA=="/>
</Rule></Template></CertificateRules>
'@
        $r = Request-LabCertificate User
        $denial = Get-LabOperation CertTailor 1 $started | Where-Object RequestId -eq $r.Id
        Assert-Lab ($r.Disposition -eq 2 -and $denial.Text -match 'requires CA Basic Constraints') `
            "$label raw key usage cannot grant certificate signing on a user certificate"

        $invalid = $sample.Replace('attribute="employeeID"', 'attribute="carLicense"')
        Set-LabRules $invalid
        $r = Request-LabCertificate User
        $log = Get-WinEvent -FilterHashtable @{LogName='Application';ProviderName='CertTailor';Id=1} -MaxEvents 1
        Assert-Lab ($r.Disposition -eq 2 -and $r.Status -eq -2146877423 -and
            $log.Message -match "Request $($r.Id),.*carLicense") `
            "$label missing AD input denies issuance and logs the request"

        # An embedded script's changes reach the signed certificate, and its errors deny without their text.
        $scripted = @'
<CertificateRules>
  <Rule name="Scripted">
    <Script requestProperties="RequesterName" userAttributes="department employeeID"><![CDATA[
param($Request)
if ($Request.Properties.RequesterName -like '*\Fail') { throw "Script denial $($Request.User.employeeID.Text)" }
@{
  Subject = @{ OrgUnit = $Request.User.department[0].Text }
  Extensions = @(
    @{ Oid = '1.3.6.1.4.1.32473.1.8'; Encoding = 'utf8'; Value = $Request.User.employeeID[0].Text }
    @{ Oid = '1.3.6.1.4.1.32473.1.9'; Encoding = 'utf8'; Value = $Request.Properties.RequesterName })
  MaxValidityDays = 20
}
]]></Script>
  </Rule>
  <Template id="User"><Apply rule="Scripted"/></Template>
</CertificateRules>
'@
        Set-LabRules $scripted
        $r = Request-LabCertificate User
        if ($r.Disposition -ne 3) { throw "$label scripted issuance returned $($r.Message)" }
        $cert = $r.Certificate
        $requester = [Text.Encoding]::UTF8.GetString($cert.Extensions["$oid.9"].RawData, 2,
            $cert.Extensions["$oid.9"].RawData.Length - 2)
        Assert-Lab ($cert.SubjectName.Decode('UseNewLines').Contains('OU=Engineering') -and
            [BitConverter]::ToString($cert.Extensions["$oid.8"].RawData) -eq '0C-05-43-54-2D-34-32' -and
            $requester -like '*\Administrator' -and ($cert.NotAfter - $cert.NotBefore).TotalDays -le 20.01) `
            "$label script subject, extensions and validity from directory and request inputs"
        # The binary SID cannot be compared as UTF-8 text. A later criterion must fail before the first script runs.
        $marker = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
        try
        {
            Set-LabRules @"
<CertificateRules><Rule name="First"><Script>[IO.File]::WriteAllText('$marker','ran')</Script></Rule>
<Rule name="Binary"><When attribute="objectSid" equals="text"/><MaxValidity days="1"/></Rule>
<Template id="User"><Apply rule="First"/><Apply rule="Binary"/></Template></CertificateRules>
"@
            $r = Request-LabCertificate User
            $errorEvent = Get-LabOperation CertTailor 1 $started | Where-Object RequestId -eq $r.Id
            Assert-Lab ($r.Disposition -eq 2 -and $errorEvent.Target -eq 'Binary' -and ![IO.File]::Exists($marker)) `
                "$label a later match failure prevents all policy scripts from running"
        }
        finally { [IO.File]::Delete($marker) }
        $failing = $scripted.Replace("-like '*\Fail'", "-like '*'")
        Set-LabRules $failing
        $r = Request-LabCertificate User
        $log = Get-WinEvent -FilterHashtable @{LogName='Application';ProviderName='CertTailor';Id=1} -MaxEvents 1
        Assert-Lab ($r.Disposition -eq 2 -and $r.Status -eq -2146877423 -and
            $log.Message -match "Request $($r.Id),.*PowerShellScriptException" -and $log.Message -notmatch 'CT-42') `
            "$label script error denies issuance and logs only its type"

        # Audit the native request even when a selector proposes another template. The CA must see the original.
        $marker = Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
        try
        {
            Set-LabRules @"
<CertificateRules auditOnly="true">
  <Rule name="Default"><UseTemplate id="User"/></Rule>
  <Rule name="Route"><UseTemplate id="EFS"/></Rule>
  <Rule name="Trial">
    <Extension oid="$oid.9" encoding="utf8" value="private-trial-value"/>
    <MaxValidity days="1"/>
    <Script>[IO.File]::WriteAllText('$marker','ran')</Script>
  </Rule>
  <Template id="User"><Apply rule="Default"/><Apply rule="Route"/></Template>
  <Template id="EFS"><Apply rule="Trial"/></Template>
</CertificateRules>
"@
            $r = Request-LabCertificate User
            $audit = @(Get-LabOperation CertTailor (1,103,107,108,111,113,114,115) $started |
                Where-Object RequestId -eq $r.Id)
            Assert-Lab ($r.Disposition -eq 3 -and !$r.Certificate.Extensions["$oid.9"] -and
                ($r.Certificate.NotAfter - $r.Certificate.NotBefore).TotalDays -gt 1 -and
                $audit.ProposedTemplate -contains 'EFS' -and $audit.Field -contains "$oid.9" -and
                $audit.Executed -contains 'False' -and $audit.Code -contains 115 -and
                !($audit | Where-Object Code -in 1,107,108,111,114) -and ![IO.File]::Exists($marker) -and
                ($audit.Text -join ' ') -notmatch 'private-trial-value' -and
                @($audit | Where-Object { $_.Code -eq 103 -and $_.Template -in 'User',$templateOid }).Count -eq 1) `
                "$label audit retains native template and dates, skips writes and scripts and reports conflicts"

            # A trial selector cannot override an enforced route. Test edits on the approved template.
            Set-LabRules @"
<CertificateRules>
  <Rule name="Route"><UseTemplate id="EFS"/></Rule>
  <Rule name="Stay" auditOnly="true"><UseTemplate id="User"/></Rule>
  <Rule name="Enforce"><Extension oid="$oid.8" encoding="utf8" value="active"/><MaxValidity days="90"/></Rule>
  <Rule name="Broken" auditOnly="true"><Subject name="OrgUnit" attribute="noSuchTrialAttribute"/></Rule>
  <Rule name="Shorter Lifetime" auditOnly="true">
    <RemoveExtension oid="$oid.8"/><MaxValidity days="30"/>
    <Script>[IO.File]::WriteAllText('$marker','ran')</Script>
  </Rule>
  <Template id="User"><Apply rule="Route"/><Apply rule="Stay"/></Template>
  <Template id="EFS"><Apply rule="Broken"/><Apply rule="Enforce"/><Apply rule="Shorter Lifetime"/></Template>
</CertificateRules>
"@
            $r = Request-LabCertificate User
            $trace = @(Get-LabOperation CertTailor (1,103,107,108,111,113,114) $started |
                Where-Object RequestId -eq $r.Id)
            $trials = @($trace | Where-Object AuditOnly -eq 'True')
            $days = if ($r.Certificate) { ($r.Certificate.NotAfter - $r.Certificate.NotBefore).TotalDays }
            Assert-Lab ($r.Disposition -eq 3 -and $days -eq 90 -and $r.Certificate.Extensions["$oid.8"] -and
                ($trace | Where-Object Code -eq 111).Selected -eq 'EFS' -and
                ($trace | Where-Object Code -eq 107).Rule -eq 'Enforce' -and
                ($trials | Where-Object AuditRule -eq 'Stay').ProposedTemplate -eq 'User' -and
                ($trials | Where-Object Code -eq 114).AuditRule -eq 'Broken' -and
                ($trials | Where-Object MaxDays -eq 30).AuditRule -eq 'Shorter Lifetime' -and
                $trials.Executed -contains 'False' -and ![IO.File]::Exists($marker) -and
                !($trials | Where-Object Code -in 1,107,108,111)) `
                "$label individual trials leave the enforced route, extension and validity intact"

            # A trial by itself must not change the template or mask a failure in a required rule.
            Set-LabRules @"
<CertificateRules>
  <Template id="User">
    <Rule auditOnly="true"><UseTemplate id="EFS"/></Rule>
    <Rule><Subject name="OrgUnit" attribute="noSuchRequiredAttribute"/></Rule>
  </Template>
</CertificateRules>
"@
            $r = Request-LabCertificate User
            $trace = @(Get-LabOperation CertTailor (1,111,113,114) $started | Where-Object RequestId -eq $r.Id)
            Assert-Lab ($r.Disposition -eq 2 -and $trace.Code -contains 1 -and $trace.Code -notcontains 111 -and
                $trace.ProposedTemplate -contains 'EFS') "$label an enforced failure still denies the request"
        }
        finally { [IO.File]::Delete($marker) }

        Set-LabRules @'
<CertificateRules auditOnly="true">
  <Template id="User"><Rule><Subject name="OrgUnit" attribute="noSuchTrialAttribute"/></Rule></Template>
</CertificateRules>
'@
        $r = Request-LabCertificate User
        $warnings = Get-LabOperation CertTailor 114 $started | Where-Object RequestId -eq $r.Id
        $denied = Request-LabCertificate UnpublishedCertTailorLab
        Assert-Lab ($r.Disposition -eq 3 -and $warnings.Outcome -eq 'AuditFailed' -and
            $denied.Disposition -eq 2 -and $denied.Status -eq -2146875392) `
            "$label audit preserves Windows approval and denial when rule evaluation fails"
    }
}
finally
{
    foreach ($name in 'url','otherTelephone','department','employeeID')
    {
        $old = @($account.$name | Where-Object { $_ -ne $null })
        if ($old.Count) { Set-ADUser $account -Server localhost -Replace @{$name=[string[]]$old} }
        else { Set-ADUser $account -Server localhost -Clear $name }
    }
    Set-ItemProperty $caKey SubjectTemplate ([string[]]$rdns)
    Set-ItemProperty $policyKey RequestDisposition $disposition
    [IO.File]::WriteAllBytes($settings, $original)
    Restart-LabCA $ca
}
