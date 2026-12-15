param([Parameter(Mandatory)][string]$Release, [Parameter(Mandatory)][string]$WorkingDirectory)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot Enrollment.ps1)
$installed = Join-Path $env:ProgramFiles 'CertTailor'
if ($env:COMPUTERNAME -ne 'CT-CA' -or (Get-Service CertSvc).Status -ne 'Stopped')
{
    throw 'Run the registration checks on the stopped validation CA.'
}
$file = [IO.Path]::Combine($WorkingDirectory, 'Rejected.xml')
$null = [Reflection.Assembly]::LoadFrom((Join-Path $Release 'CertTailor.dll'))

function Assert-RejectedRules([string]$Xml)
{
    [IO.File]::WriteAllText($file, $Xml)
    try { [CertTailor.PolicyModule]::ValidateRules($file) }
    catch [System.Management.Automation.MethodInvocationException] { return }
    throw "Rules validation accepted invalid XML: $Xml"
}

$missing = '<Template id="MissingTemplate"><Rule><MaxValidity days="1"/></Rule></Template>'
foreach ($invalid in @('<CertificateRules xmlns="urn:foreign"/>',
    '<!DOCTYPE example [<!ENTITY e "test">]><CertificateRules/>',
    "<CertificateRules>$missing</CertificateRules>"))
{
    Assert-RejectedRules $invalid
}
Assert-Lab $true 'Rejects unknown schemas, DTDs and unresolved templates'

# Both stages must refer to the same template through a single binding.
$root = (Get-ADRootDSE -Server localhost).configurationNamingContext
$filter = '(&(objectClass=pKICertificateTemplate)(cn=User))'
$template = Get-ADObject -Server localhost -SearchBase $root -LDAPFilter $filter -Properties msPKI-Cert-Template-OID
$oid = $template.'msPKI-Cert-Template-OID'
if (!$oid) { throw 'Missing User template OID.' }
Assert-RejectedRules @"
<CertificateRules>
  <Template id="User"><Rule><UseTemplate id="EFS"/></Rule></Template>
  <Template id="$oid"><Rule><MaxValidity days="10"/></Rule></Template>
</CertificateRules>
"@
Assert-Lab $true 'Rejects duplicate template aliases across selection and certificate rules'

foreach ($item in @('<Extension oid="1.3.6.1.4.1.311.25.2" encoding="der" value="AgEB"/>',
    '<RemoveExtension oid="2.5.29.19"/>','<RemoveExtension oid="1.3.6.1.4.1.311.20.2"/>',
    '<RemoveExtension oid="1.3.6.1.4.1.311.21.7"/>','<Subject name="OrgUnit" value="a" attribute="cn"/>',
    '<Extension oid="1.2.3.4" encoding="der" value="MAM="/>','<NotAfter value="not-a-date"/>',
    '<Subject name="Country" value="United States"/>','<Script>if (</Script>'))
{
    Assert-RejectedRules "<CertificateRules><Rule name='Invalid'>$item</Rule></CertificateRules>"
}
Assert-Lab $true 'Protected certificate fields, conflicting inputs and malformed DER or dates are rejected'
$invalidEntries = '<When attribute="cn" templateAttribute="cn" equals="User"/><MaxValidity days="1"/>',
    '<When requestProperty="AfterIssuanceOnly" exists="true"/><MaxValidity days="1"/>',
    '<When templateAttribute="displayName" inChain="CN=Example,DC=ctlab,DC=test"/><MaxValidity days="1"/>',
    '<Subject name="Title" templateAttribute="displayName" pattern="(" replacement="$1"/>',
    '<Subject name="Title" attribute="department" pattern=".*"/>',
    '<Extension oid="1.2.3.4" encoding="der" templateAttribute="objectGUID" pattern=".*" replacement="x"/>'
foreach ($entry in $invalidEntries)
{
    Assert-RejectedRules "<CertificateRules><Rule name='Invalid'>$entry</Rule></CertificateRules>"
}
Assert-Lab $true 'Rejects ambiguous property sources, misplaced nested comparisons, and invalid regex transformations'
$names = 'CertTailor.dll','CertTailor.Editor.exe','CertTailor.Editor.exe.config','Rules.xml'
$before = @($names | ForEach-Object { (Get-FileHash -LiteralPath (Join-Path $installed $_)).Hash })
$subject = '<Rule><Subject name="UnstructuredAddress" value="Lab"/></Rule>'
[IO.File]::WriteAllText($file, "<CertificateRules><Template id='User'>$subject</Template></CertificateRules>")
$rejected = $false
$started = Get-Date
$priorRecord = (Get-WinEvent -LogName Application -MaxEvents 1).RecordId
try { & (Join-Path $Release 'Register-CertTailor.ps1') -RulesPath $file }
catch { $rejected = $_.Exception.ToString() -match 'SubjectTemplate omits configured fields' }
$after = @($names | ForEach-Object { (Get-FileHash -LiteralPath (Join-Path $installed $_)).Hash })
Assert-Lab ($rejected -and !(Compare-Object $before $after)) `
    'Registration preflight preserves all installed files on rejection'
$audit = @(Get-LabOperation CertTailor (300,301,303) $started | Where-Object {
    $_.Record -gt $priorRecord -and $_.Component -eq 'PolicyInstaller'
})
Assert-Lab ($audit.Code -contains 300 -and $audit.Code -contains 303 -and $audit.Code -notcontains 301 -and
    @($audit.OperationId | Select-Object -Unique).Count -eq 1 -and $audit.Step -contains 'ValidateRules') `
    'Rejected registration records the failing stage without reporting installation success'

# Exercise an upgrade while the Windows policy is selected and the product's saved disposition differs.
$modules = (Get-Item 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration')
$path = Join-Path $modules.PSPath ($modules.GetValue('Active') + '\PolicyModules')
$windows = 'CertificateAuthority_MicrosoftDefault.Policy'
$current = (Get-Item -LiteralPath $path).GetValue('Active')
$custom = Join-Path $path 'CertTailor.Policy'
$value = (Get-Item -LiteralPath $custom).GetValue('RequestDisposition')
$other = if ((Get-Item -LiteralPath (Join-Path $path $windows)).GetValue('RequestDisposition') -eq 1) { 257 } else { 1 }
try
{
    Set-ItemProperty -LiteralPath $custom -Name RequestDisposition -Value $other
    Set-ItemProperty -LiteralPath $path -Name Active -Value $windows
    & (Join-Path $Release 'Register-CertTailor.ps1') -RulesPath (Join-Path $installed 'Rules.xml') | Out-Null
    $saved = (Get-Item -LiteralPath $custom).GetValue('RequestDisposition')
    Assert-Lab ($saved -eq $other) 'Upgrade retains CA policy settings'
}
finally
{
    Set-ItemProperty -LiteralPath $custom -Name RequestDisposition -Value $value
    Set-ItemProperty -LiteralPath $path -Name Active -Value $current
}

# A failed publication must restore replaced files and remove new ones before it releases the config lock.
. (Join-Path $Release 'OperationLog.ps1')
. (Join-Path $Release 'Registration.ps1')
$scratch = [IO.Directory]::CreateDirectory((Join-Path $WorkingDirectory 'Rollback')).FullName
[IO.File]::WriteAllText("$scratch\First",'original')
$audit = @{ Component='Validation' }
$eventSource = 'CertTailor'
try
{
    Invoke-Registration $scratch 'Rules.xml' {
        [IO.File]::WriteAllText("$stage\First",'updated')
        $dll = 'CertTailor.Exit.dll'
        [IO.File]::Copy((Join-Path $Release $dll),(Join-Path $stage $dll))
        $moduleType = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes((Join-Path $stage $dll))).GetType(
            'CertTailor.ExitModule')
        Publish-StagedFiles $stage $scratch @('First',$dll) $filesWritten
        Register-ModuleAssembly (Join-Path $scratch $dll) $moduleType
        throw 'Fixture publication failure.'
    }
}
catch { if ($_.Exception.Message -ne 'Fixture publication failure.') { throw } }
$restored = [IO.File]::ReadAllText("$scratch\First") -ceq 'original' -and
    @(Get-ChildItem -LiteralPath $scratch -Force).Count -eq 1
Assert-Lab $restored 'Registration restores replaced files and removes a newly registered assembly'

# Registry rollback restores explicit permissions as well as the values and subkeys.
$testKey = 'SOFTWARE\CertTailor-Validation-' + [guid]::NewGuid().ToString('N')
$registry = [Microsoft.Win32.Registry]::LocalMachine
try
{
    $originalAcl = foreach ($node in $testKey,($testKey + '\Child'))
    {
        $key = $registry.CreateSubKey($node)
        try
        {
            $acl = $key.GetAccessControl()
            $sid = [Security.Principal.SecurityIdentifier]::new('S-1-5-19')
            $acl.AddAccessRule([Security.AccessControl.RegistryAccessRule]::new($sid,'ReadKey','Allow'))
            $key.SetAccessControl($acl)
            $key.SetValue('Label','original')
            $key.GetAccessControl().Sddl
        }
        finally { $key.Dispose() }
    }
    try
    {
        Invoke-Registration $scratch 'Rules.xml' {
            Save-RegistrationKey "HKEY_LOCAL_MACHINE\$testKey"
            $registry.DeleteSubKeyTree($testKey)
            $registry.CreateSubKey("$testKey\Replacement").Dispose()
            throw 'Registry fixture failure.'
        }
    }
    catch { if ($_.Exception.Message -ne 'Registry fixture failure.') { throw } }
    $restoredAcl = foreach ($node in $testKey,($testKey + '\Child'))
    {
        $key = $registry.OpenSubKey($node)
        try
        {
            if ($key.GetValue('Label') -cne 'original') { throw 'Registry value changed during recovery.' }
            $key.GetAccessControl().Sddl
        }
        finally { $key.Dispose() }
    }
    Assert-Lab (!(Compare-Object $originalAcl $restoredAcl) -and
        !(Test-Path -LiteralPath "HKLM:\$testKey\Replacement")) 'Registry rollback restores values, subkeys and ACLs'
}
finally { $registry.DeleteSubKeyTree($testKey,$false) }
