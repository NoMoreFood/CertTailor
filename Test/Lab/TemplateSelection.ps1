param()

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot Enrollment.ps1)
$started = Get-Date
if ($env:COMPUTERNAME -ne 'CT-CA' -or (Get-ADDomain -Server localhost).DNSRoot -ne 'ctlab.test')
{
    throw 'Run these issuance checks on the dedicated CertTailor validation CA.'
}
$caSettings = Get-LabCAKey
$ca = "$env:COMPUTERNAME\$($caSettings.PSChildName)"
$policyKey = "$($caSettings.PSPath)\PolicyModules\CertTailor.Policy"
$rulesPath = Join-Path $env:ProgramFiles 'CertTailor\Rules.xml'
$original = [IO.File]::ReadAllBytes($rulesPath)
$disposition = (Get-Item $policyKey).GetValue('RequestDisposition')
$rdns = $caSettings.GetValue('SubjectTemplate') # SCEP setup adds fields that other suites expect to be missing.
$services = "CN=Public Key Services,CN=Services,$((Get-ADRootDSE -Server localhost).configurationNamingContext)"
$scepKey = 'HKLM:\SOFTWARE\Microsoft\Cryptography\MSCEP'
$slots = 'SignatureTemplate','EncryptionTemplate','GeneralPurposeTemplate'
$scepSettings = $null

# The service account can enroll for every fixture template except the restricted one.
$bytes = [byte[]]::new(24)
$random = [Security.Cryptography.RandomNumberGenerator]::Create()
try { $random.GetBytes($bytes) } finally { $random.Dispose() }
$password = ConvertTo-SecureString ('Ct!1' + [Convert]::ToBase64String($bytes)) -AsPlainText -Force
$account = Get-ADUser -LDAPFilter '(sAMAccountName=CTScepService)' -Server localhost
if (!$account)
{
    $account = New-ADUser CTScepService -SamAccountName CTScepService -AccountPassword $password -Enabled $true `
        -PasswordNeverExpires $true -Server localhost -PassThru
    Add-ADGroupMember IIS_IUSRS $account -Server localhost
}
$container = Get-ADObject "CN=OID,$services" -Properties msPKI-Cert-Template-OID -Server localhost
$oidRoot = $container.'msPKI-Cert-Template-OID'
$oids = @{}
$templates = [ordered]@{ CTScepIntake=365; CTScepWiFi=90; CTScepVpn=180; CTScepRestricted=60 }
foreach ($name in $templates.Keys)
{
    $oids[$name] = "$oidRoot.5591.$($templates[$name])"
    $dn = "CN=$name,CN=Certificate Templates,$services"
    if (!(Get-ADObject -LDAPFilter "(cn=$name)" -SearchBase "CN=Certificate Templates,$services" -Server localhost))
    {
        $purpose = [string[]]'1.3.6.1.5.5.7.3.2'
        New-ADObject -Name $name -Type pKICertificateTemplate -Path "CN=Certificate Templates,$services" `
            -Server localhost -OtherAttributes @{
            displayName=$name; flags=0x20040; revision=100; pKIDefaultKeySpec=1; pKIMaxIssuingDepth=0
            pKIKeyUsage=[byte[]](0xA0,0); pKICriticalExtensions='2.5.29.15'; pKIExtendedKeyUsage=$purpose
            pKIExpirationPeriod=[BitConverter]::GetBytes(-[timespan]::FromDays($templates[$name]).Ticks)
            pKIOverlapPeriod=[BitConverter]::GetBytes(-[timespan]::FromDays(2).Ticks)
            pKIDefaultCSPs='1,Microsoft RSA SChannel Cryptographic Provider'
            'msPKI-Certificate-Application-Policy'=$purpose; 'msPKI-RA-Signature'=0; 'msPKI-Enrollment-Flag'=0
            'msPKI-Private-Key-Flag'=0; 'msPKI-Certificate-Name-Flag'=1; 'msPKI-Minimal-Key-Size'=2048
            'msPKI-Template-Schema-Version'=2; 'msPKI-Template-Minor-Revision'=1
            'msPKI-Cert-Template-OID'=$oids[$name]
        }
    }
    $entry = [ADSI]"LDAP://localhost/$dn"
    $security = $entry.psbase.ObjectSecurity
    $readers = [Security.Principal.SecurityIdentifier]'S-1-5-11'
    $security.AddAccessRule([DirectoryServices.ActiveDirectoryAccessRule]::new($readers,'GenericRead','Allow'))
    if ($name -ne 'CTScepRestricted')
    {
        $enroll = [guid]'0e10c968-78fb-11d2-90d4-00c04f79dc55'
        $security.AddAccessRule([DirectoryServices.ActiveDirectoryAccessRule]::new(
            $account.SID,'ExtendedRight','Allow',$enroll))
    }
    $entry.psbase.CommitChanges()
}
& certutil.exe -setcatemplates ('+' + ($templates.Keys -join ',')) | Out-Null
if ($LASTEXITCODE) { throw 'Could not publish the SCEP fixture templates.' }

function Set-SelectionRules([string]$Mode, [string]$Extra = '', [string]$Assigned = '')
{
    [IO.File]::WriteAllText($rulesPath, @"
<CertificateRules useGlobalCatalog="$Mode">
  <Rule name="Device"><When requestProperty="Subject.OrgUnit" exists="true"/><UseTemplate id="CTScepWiFi"/></Rule>
  <Rule name="VPN"><When requestProperty="Subject.OrgUnit" equals="VPN"/>
    <UseTemplate id="$($oids.CTScepVpn)"/></Rule>
  <Rule name="Restricted"><When requestProperty="Subject.OrgUnit" equals="Restricted"/>
    <UseTemplate id="CTScepRestricted"/></Rule>
  <Rule name="Classic"><When requestProperty="Subject.OrgUnit" equals="Classic"/><UseTemplate id="WebServer"/></Rule>
  <Rule name="Label"><Extension oid="1.3.6.1.4.1.32473.1.20" encoding="utf8" value="VPN"/></Rule>
  $Extra
  <Template id="CTScepIntake" lookupRequestProperty="Subject.EMail" lookupUserAttribute="mail">
    <Apply rule="Device"/><Apply rule="VPN"/><Apply rule="Restricted"/><Apply rule="Classic"/>$Assigned
  </Template>
  <Template id="CTScepVpn"><Apply rule="Label"/></Template>
</CertificateRules>
"@)
    Restart-LabCA $ca
}

function Request-ScepCertificate([string]$Subject)
{
    # Use the Windows SCEP client with the same web endpoint that a managed device calls.
    $url = 'http://localhost/certsrv/mscep/mscep.dll/pkiclient.exe?operation='
    $web = [Net.WebClient]::new()
    $key = New-Object -ComObject X509Enrollment.CX509PrivateKey
    $key.ProviderName = 'Microsoft Enhanced RSA and AES Cryptographic Provider'
    $key.ProviderType = 24
    $key.KeySpec = 1
    $key.Silent = $true
    $key.Length = 2048
    $key.Create()
    try
    {
        $dn = New-Object -ComObject X509Enrollment.CX500DistinguishedName
        $dn.Encode($Subject, 0)
        $hash = New-Object -ComObject X509Enrollment.CObjectId
        $hash.InitializeFromAlgorithmName(1, 0, 0, 'SHA256')
        $csr = New-Object -ComObject X509Enrollment.CX509CertificateRequestPkcs10
        $csr.InitializeFromPrivateKey(1, $key, '')
        $csr.Subject = $dn
        $csr.HashAlgorithm = $hash
        $scep = New-Object -ComObject X509Enrollment.CX509SCEPEnrollment
        $authority = [Convert]::ToBase64String($web.DownloadData($url + 'GetCACert&message=x'))
        $scep.Initialize($csr, '', 0, $authority, 1)
        $scep.ServerCapabilities = $web.DownloadString($url + 'GetCACaps&message=x')
        $message = [Convert]::FromBase64String($scep.CreateRequestMessage(1))
        $web.Headers['Content-Type'] = 'application/x-pki-message'
        $reply = [Convert]::ToBase64String($web.UploadData($url + 'PKIOperation', $message))
        $status = $scep.ProcessResponseMessage($reply, 1)
        $certificate = $null
        if ($status -eq 0)
        {
            $certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new(
                [Convert]::FromBase64String($scep.Certificate(1)))
        }
        [pscustomobject]@{ Disposition=$(if ($status -eq 0) { 3 } else { 2 }); Certificate=$certificate }
    }
    finally
    {
        if ($key.Opened) { $key.Delete() }
        $web.Dispose()
    }
}

function Test-Template($Result, [string]$Name)
{
    if ($Result.Disposition -ne 3) { return $false }
    $info = $Result.Certificate.Extensions['1.3.6.1.4.1.311.21.7']
    $days = ($Result.Certificate.NotAfter - $Result.Certificate.NotBefore).TotalDays
    $info -and $info.Format($false) -match ([regex]::Escape($oids[$Name]) + '\b(?!\.)') -and
        [Math]::Abs($days - $templates[$Name]) -lt 1
}

function New-TemplateExtension([string]$Name, [string]$Oid, [int]$Major = 100)
{
    $extension = New-Object -ComObject X509Enrollment.CX509ExtensionTemplateName
    $extension.InitializeEncode($Name)
    $extension
    $id = New-Object -ComObject X509Enrollment.CObjectId
    $id.InitializeFromValue($Oid)
    $extension = New-Object -ComObject X509Enrollment.CX509ExtensionTemplate
    $extension.InitializeEncode($id, $Major, 1)
    $extension
}

try
{
    Set-ItemProperty $policyKey RequestDisposition 1
    Set-SelectionRules false
    if (!(Test-Path $scepKey))
    {
        Set-ADAccountPassword $account -NewPassword $password -Reset -Server localhost
        $null = Install-WindowsFeature ADCS-Device-Enrollment
        $null = Install-AdcsNetworkDeviceEnrollmentService -ServiceAccountName 'CTLAB\CTScepService' -Force `
            -ServiceAccountPassword $password -RAName CertTailor-Lab-RA -RACountry US -SigningKeyLength 2048 `
            -SigningProviderName 'Microsoft Strong Cryptographic Provider' -EncryptionKeyLength 2048 `
            -EncryptionProviderName 'Microsoft Strong Cryptographic Provider'
    }
    $scepSettings = @{ Password=(Get-Item "$scepKey\EnforcePassword").GetValue('EnforcePassword') }
    foreach ($slot in $slots)
    {
        $scepSettings[$slot] = (Get-Item $scepKey).GetValue($slot)
        Set-ItemProperty $scepKey $slot CTScepIntake
    }
    Set-ItemProperty "$scepKey\EnforcePassword" EnforcePassword 0
    & iisreset.exe | Out-Null
    if ($LASTEXITCODE) { throw 'Could not restart the SCEP web service.' }

    foreach ($mode in 'false','true')
    {
        $label = if ($mode -eq 'true') { 'GC' } else { 'DC' }
        if ($mode -eq 'true') { Set-SelectionRules $mode }
        $wifi = Request-ScepCertificate 'CN=device1,OU=WiFi'
        $vpn = Request-ScepCertificate 'CN=device2,OU=VPN'
        $plain = Request-ScepCertificate 'CN=device3'
        Assert-Lab ((Test-Template $wifi CTScepWiFi) -and (Test-Template $vpn CTScepVpn) -and
            (Test-Template $plain CTScepIntake)) "$label one SCEP template leads to three, and the last match wins"
        Assert-Lab ($vpn.Certificate.Extensions['1.3.6.1.4.1.32473.1.20'] -and
            !$wifi.Certificate.Extensions['1.3.6.1.4.1.32473.1.20']) "$label rules of the selected template apply"
        $denied = Request-ScepCertificate 'CN=device4,OU=Restricted'
        $row = & certutil.exe -view -restrict 'CommonName=device4,Disposition=31' -out 'Request.StatusCode' csv
        Assert-Lab ($denied.Disposition -eq 2 -and $row[-1] -match '80094012') `
            "$label the SCEP account needs Enroll permission on the selected template"

        # Every template identity inside the request must follow the selection, including an unrelated one.
        $extensions = New-TemplateExtension CTScepIntake $oids.CTScepIntake
        $replaced = Request-LabCertificate CTScepIntake 'CN=Named,OU=VPN' -Extensions $extensions
        $inferred = Request-LabCertificate '' 'CN=Inferred,OU=VPN' -Extensions $extensions
        $byOid = Request-LabCertificate '' 'CN=Identified,OU=VPN' -Extensions $extensions[1]
        Assert-Lab ((Test-Template $replaced CTScepVpn) -and (Test-Template $inferred CTScepVpn) -and
            (Test-Template $byOid CTScepVpn)) "$label selection from an attribute, a template name and a template OID"
        $classic = Request-LabCertificate CTScepIntake 'CN=Classic,OU=Classic' -Extensions $extensions
        Assert-Lab ($classic.Disposition -eq 3 -and
            $classic.Certificate.Extensions['1.3.6.1.4.1.311.20.2'].Format($false) -match 'WebServer' -and
            !$classic.Certificate.Extensions['1.3.6.1.4.1.311.21.7'] -and
            !$replaced.Certificate.Extensions['1.3.6.1.4.1.311.20.2']) `
            "$label selection of a version 1 template, and no certificate names the requested template"
        $conflict = Request-LabCertificate CTScepIntake 'CN=Conflict' -Extensions (
            New-TemplateExtension CTScepVpn $oids.CTScepVpn)
        Assert-Lab ($conflict.Disposition -eq 2 -and $conflict.Status -eq -2146875390) `
            "$label native denial of conflicting templates when no rule selects one"
    }

    # Windows also reads a template name in other string types, which must not avoid the selection rules.
    $id = New-Object -ComObject X509Enrollment.CObjectId
    $id.InitializeFromValue('1.3.6.1.4.1.311.20.2')
    $utf8 = [byte[]](0x0C,12) + [Text.Encoding]::UTF8.GetBytes('CTScepIntake')
    $odd = New-Object -ComObject X509Enrollment.CX509Extension
    $odd.Initialize($id, 1, [Convert]::ToBase64String($utf8))
    $bypass = Request-LabCertificate '' 'CN=Bypass,OU=VPN' -Extensions $odd
    Assert-Lab ($bypass.Disposition -eq 2 -and $bypass.Status -eq -2146877423) `
        'A template identity that only Windows recognizes cannot avoid the selection rules'

    # A held request selects the same template again when a CA manager releases it.
    Set-ItemProperty $policyKey RequestDisposition 257
    Restart-LabCA $ca
    $pending = Request-LabCertificate CTScepIntake 'CN=Held,OU=VPN' -Extensions $extensions
    $admin = New-Object -ComObject CertificateAuthority.Admin
    $client = New-Object -ComObject CertificateAuthority.Request
    try
    {
        $issued = $admin.ResubmitRequest($ca, $pending.Id)
        $null = $client.RetrievePending($pending.Id, $ca)
        $held = [pscustomobject]@{ Disposition=$issued; Certificate=
            [Security.Cryptography.X509Certificates.X509Certificate2]::new(
                [Convert]::FromBase64String($client.GetCertificate(1))) }
    }
    finally
    {
        $null = [Runtime.InteropServices.Marshal]::ReleaseComObject($client)
        $null = [Runtime.InteropServices.Marshal]::ReleaseComObject($admin)
    }
    Assert-Lab ($pending.Disposition -eq 5 -and (Test-Template $held CTScepVpn)) 'Selection survives manager approval'
    Set-ItemProperty $policyKey RequestDisposition 1

    # The binary SID cannot be compared as UTF-8 text, so the criterion fails before Windows sees the request.
    $broken = '<Rule name="Broken"><When attribute="objectSid" equals="text"/><UseTemplate id="CTScepWiFi"/></Rule>'
    Set-SelectionRules false $broken '<Apply rule="Broken"/>'
    $mail = (Get-ADUser Administrator -Properties mail -Server localhost).mail
    $failed = Request-LabCertificate CTScepIntake "CN=Failed,OU=VPN,E=$mail"
    $log = Get-LabOperation CertTailor 1 $started | Where-Object RequestId -eq $failed.Id
    Assert-Lab ($failed.Disposition -eq 2 -and $failed.Status -eq -2146877423 -and $log.Template -eq 'CTScepIntake') `
        'A failed selection denies the request and identifies it in the log'
    $audit = @(Get-LabOperation CertTailor 111 $started)
    Assert-Lab (@($audit | Where-Object { $_.Template -eq 'CTScepIntake' -and $_.Selected -eq 'CTScepVpn' -and
        $_.Rule -eq 'VPN' }).Count -ge 1) 'The log records the requested template, selected template and rule'
}
finally
{
    if ($scepSettings)
    {
        foreach ($slot in $slots) { Set-ItemProperty $scepKey $slot $scepSettings[$slot] }
        Set-ItemProperty "$scepKey\EnforcePassword" EnforcePassword $scepSettings.Password
        & iisreset.exe | Out-Null
    }
    Set-ItemProperty $caSettings.PSPath SubjectTemplate ([string[]]$rdns)
    Set-ItemProperty $policyKey RequestDisposition $disposition
    [IO.File]::WriteAllBytes($rulesPath, $original)
    Restart-LabCA $ca
}
