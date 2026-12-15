param([string]$AssemblyPath = (Join-Path $PSScriptRoot '..\Build\Temp\bin\Release\CertTailor.dll'))

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Xml.Linq
$assembly = [Reflection.Assembly]::LoadFrom((Get-Item -LiteralPath $AssemblyPath).FullName)
$static = [Reflection.BindingFlags]'NonPublic,Static'
$type = $assembly.GetType('CertTailor.RuleFile', $true)
$open = $type.GetMethod('OpenForEditing', $static)
$bind = $type.GetMethod('Bind', $static)
$match = $assembly.GetType('CertTailor.CertificateRules').GetMethod('MatchesRule', $static)

# Open a mixed library with a name collision and an inline rule between two named assignments.
$xml = @'
<CertificateRules>
  <Rule name="User Rule 1" match="any">
    <When attribute="department" startsWith="eng"/><When attribute="title" contains="manager"/>
    <Subject name="OrgUnit" attribute="department"/>
  </Rule>
  <Rule name="Employee">
    <When attribute="employeeID" exists="true"/><When attribute="mail" endsWith="@example.test"/>
    <When attribute="memberOf" notEquals="Excluded"/><When attribute="otherMailbox" exists="false"/>
    <MaxValidity days="90"/>
  </Rule>
  <Template id="User">
    <Apply rule="employee"/><Rule auditOnly="true"><MaxValidity days="30"/></Rule><Apply rule="User Rule 1"/>
  </Template>
  <Template id="EFS"><Apply rule="User Rule 1"/></Template>
</CertificateRules>
'@
$stream = [IO.MemoryStream]::new([Text.Encoding]::UTF8.GetBytes($xml))
try { $document = $open.Invoke($null, @($stream)) }
finally { $stream.Dispose() }
$assignments = $bind.Invoke($null, @($document))
$userRules = $assignments['User']
if ($userRules.Count -ne 3 -or $userRules[0].Attribute('name').Value -ne 'Employee' -or
    $userRules[1].Attribute('name').Value -ne 'User Rule 2' -or
    $userRules[1].Attribute('auditOnly').Value -ne 'true' -or
    -not [object]::ReferenceEquals($userRules[2], $assignments['EFS'][0]))
{
    throw 'Editing changed assignment order, inline rule content, or shared rule identity.'
}

# Match the approved user's multivalued attributes using the same comparators as the CA callback.
$user = [Collections.Generic.Dictionary[string,byte[][]]]::new([StringComparer]::OrdinalIgnoreCase)
$inputs = [Activator]::CreateInstance($assembly.GetType('CertTailor.RuleInputs'),$true)
$inputs.GetType().GetField('User','Instance,NonPublic').SetValue($inputs,$user)
foreach ($pair in @{ title = 'Area Manager'; employeeID = 'CT-42'; mail = 'worker@EXAMPLE.TEST' }.GetEnumerator())
{
    $user.Add($pair.Key, [byte[][]]@(, [Text.Encoding]::UTF8.GetBytes($pair.Value)))
}
$user.Add('memberOf', [byte[][]]@(, [Text.Encoding]::UTF8.GetBytes('Engineering')))
if (-not $match.Invoke($null, @($userRules[0], $inputs)) -or -not $match.Invoke($null, @($userRules[2], $inputs)))
{
    throw 'The All and Any rules should both match this enrollee.'
}
$user['memberOf'] = [byte[][]]@([Text.Encoding]::UTF8.GetBytes('Engineering'),
    [Text.Encoding]::UTF8.GetBytes('Excluded'))
if ($match.Invoke($null, @($userRules[0], $inputs))) { throw 'The excluded membership should prevent a match.' }
$null = $user.Remove('memberOf')
if ($match.Invoke($null, @($userRules[0], $inputs))) { throw 'A missing attribute must not satisfy Does Not Equal.' }

# Ambiguous or dangling assignments must reject the entire configuration.
$select = '<UseTemplate id="EFS"/>'
$null = $bind.Invoke($null, @([Xml.Linq.XDocument]::Parse($xml.Replace('<MaxValidity days="90"/>', $select))))
foreach ($invalid in @($xml.Replace('rule="employee"', 'rule="Unknown"'),
    $xml.Replace('auditOnly="true"', 'auditOnly="maybe"'),
    $xml.Replace('rule="employee"', 'rule="User Rule 1"'), $xml.Replace('name="Employee"', 'name="user rule 1"'),
    $xml.Replace('<MaxValidity days="90"/>', $select + '<MaxValidity days="90"/>'),
    $xml.Replace('<MaxValidity days="90"/>', $select + $select),
    $xml.Replace('<MaxValidity days="90"/>', '<Extension oid="2.5.29.15" encoding="utf8" value="abc"/>'),
    $xml.Replace('<MaxValidity days="90"/>', '<Extension oid="2.5.29.15" encoding="octets" attribute="usage"/>'),
    $xml.Replace('<MaxValidity days="90"/>', '<Extension oid="2.5.29.15" encoding="der" value="AwIAAQ=="/>'),
    $xml.Replace('<MaxValidity days="90"/>', '<Extension oid="2.5.29.15" encoding="der" value="AwMAAEE="/>'),
    $xml.Replace('<MaxValidity days="90"/>', '<Extension oid="2.5.29.15" encoding="der" value="AwIAgA=="/>'),
    $xml.Replace('<MaxValidity days="90"/>', '<Extension oid="1.2.3" encoding="der" value="MAMCAgA="/>')))
{
    $rejected = $false
    try { $null = $bind.Invoke($null, @([Xml.Linq.XDocument]::Parse($invalid))) }
    catch [System.Management.Automation.MethodInvocationException] { $rejected = $true }
    if (-not $rejected) { throw "Invalid rules were accepted. $invalid" }
}
Write-Output 'Verified reusable rules, inline import, template order, directory matches and invalid assignments.'
