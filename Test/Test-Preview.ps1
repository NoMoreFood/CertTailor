param([string]$Release = (Join-Path $PSScriptRoot '..\Build\Temp\bin\Release'))

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Xml.Linq
$core = [Reflection.Assembly]::LoadFrom((Get-Item -LiteralPath (Join-Path $Release 'CertTailor.dll')).FullName)
$editor = Join-Path (Get-Item -LiteralPath $Release).FullName 'CertTailor.Editor.exe'
$app = [Reflection.Assembly]::LoadFrom($editor)
$static = [Reflection.BindingFlags]'NonPublic,Static'
$instance = [Reflection.BindingFlags]'NonPublic,Instance'
$bind = $core.GetType('CertTailor.RuleFile').GetMethod('Bind', $static)
$type = $app.GetType('CertTailor.Editor.PreviewResult')
$evaluate = $type.GetMethod('Evaluate', $static)
$now = [datetime]::new(2030, 1, 1, 12, 0, 0, [DateTimeKind]::Utc)
$lifetime = [timespan]::FromDays(365)
$user = [Collections.Generic.Dictionary[string,byte[][]]]::new([StringComparer]::OrdinalIgnoreCase)
$inputs = [Activator]::CreateInstance($core.GetType('CertTailor.RuleInputs'),$true)
$inputs.GetType().GetField('User',$instance).SetValue($inputs,$user)
$user.Add('department', [byte[][]]@(, [Text.Encoding]::UTF8.GetBytes('Engineering')))
$user.Add('mail', [byte[][]]@(, [Text.Encoding]::UTF8.GetBytes('test@example.test')))
$user.Add('longText', [byte[][]]@(, [Text.Encoding]::UTF8.GetBytes(('x' * 150))))
$document = [Xml.Linq.XDocument]::Parse(@'
<CertificateRules>
  <Rule name="Base">
    <When attribute="department" equals="ENGINEERING"/>
    <Subject name="OrgUnit" value="Original"/>
    <SubjectAlternativeName critical="true"><Dns value="old.example.test"/></SubjectAlternativeName>
    <Extension oid="1.2.3.4" encoding="octets" critical="true" value="AP8="/>
    <Extension oid="1.2.3.5" encoding="der" value="AgEB"/>
    <MaxValidity days="90"/>
  </Rule>
  <Rule name="Other">
    <When attribute="office" exists="true"/>
    <Subject name="Title" attribute="missing"/>
  </Rule>
  <Rule name="Final">
    <Subject name="OrgUnit" attribute="department"/>
    <RemoveExtension oid="1.2.3.5"/>
    <RemoveExtension oid="1.2.3.4"/>
    <Extension oid="1.2.3.4" encoding="utf8" attribute="longText"/>
    <SubjectAlternativeName><Email attribute="mail"/><Dns value="new.example.test"/></SubjectAlternativeName>
    <NotBefore value="2030-01-10T00:00:00Z"/><MaxValidity days="10"/>
    <NotAfter value="2030-02-01T00:00:00Z"/>
  </Rule>
  <Template id="User"><Apply rule="Base"/><Apply rule="Other"/><Apply rule="Final"/></Template>
  <Template id="Reverse"><Apply rule="Final"/><Apply rule="Base"/></Template>
  <Template id="Empty"/>
  <Template id="Expired"><Rule><NotAfter value="2029-12-31T00:00:00Z"/></Rule></Template>
</CertificateRules>
'@)
$assignments = $bind.Invoke($null, @($document))

function Preview($template, $period)
{
    $result = $evaluate.Invoke($null, @($assignments[$template], $inputs, $now, $period))
    $fields = @{}
    foreach ($row in $type.GetField('Values', $instance).GetValue($result)) { $fields.Add($row[0], $row) }
    [pscustomobject]@{
        Conflicts = $type.GetField('Conflicts', $instance).GetValue($result)
        Matches = $type.GetField('Matches', $instance).GetValue($result)
        Fields = $fields
        Status = $type.GetProperty('Status', $instance).GetValue($result)
    }
}

# Confirm the final write, inherited criticality, removed extension and intersected UTC validity.
$preview = Preview 'User' $lifetime
$outcomes = ($preview.Matches | ForEach-Object { $_[0] + '/' + $_[1] }) -join ','
if ($outcomes -ne 'Base/Matched,Other/No Match,Final/Matched' -or
    $preview.Fields['Subject / Organizational Unit'][1] -ne 'Engineering' -or
    $preview.Fields['Subject / Organizational Unit'][2] -ne 'Final' -or
    $preview.Fields['1.2.3.4'][1] -cne (('x' * 150) + [Environment]::NewLine + 'Critical') -or
    $preview.Fields['1.2.3.5'][1] -ne 'Removed if present' -or
    $preview.Fields['Subject Alternative Names'][1] -notmatch 'test@example\.test' -or
    $preview.Fields['Subject Alternative Names'][1] -notmatch 'new\.example\.test' -or
    $preview.Fields['Subject Alternative Names'][1] -match 'old\.example\.test' -or
    $preview.Fields['Valid From (Estimated UTC)'][1] -ne '2030-01-10 00:00:00 UTC' -or
    $preview.Fields['Valid Until (Estimated UTC)'][1] -ne '2030-01-20 00:00:00 UTC')
{
    throw "Unexpected rule order, projected fields or estimated dates. $($preview.Status)"
}

# Check the reverse assignments, a template with no rules and a draft with an unknown template lifetime.
$reverse = Preview 'Reverse' $lifetime
$empty = Preview 'Empty' $lifetime
$draft = Preview 'User' $null
if ($reverse.Fields['Subject / Organizational Unit'][1] -ne 'Original' -or
    $reverse.Fields['1.2.3.4'][1] -notmatch 'AP8=' -or $reverse.Fields['1.2.3.5'][1] -notmatch 'AgEB' -or
    $empty.Matches.Count -ne 0 -or $empty.Fields.Count -ne 2 -or
    $draft.Fields['Validity Dates'][1] -ne 'Template lifetime unavailable' -or
    $draft.Fields['Validity Limits'][1] -notmatch 'At most 10 days')
{
    throw 'The preview lost template order or reported an incorrect validity estimate.'
}

# A bad window or action must preserve the match trace and withhold every partial field.
$expired = Preview 'Expired' $null
if ($expired.Fields.Count -or $expired.Status -notmatch 'no valid certificate lifetime')
{
    throw 'An unknown template lifetime allowed a window ending before issuance.'
}
$invalidWindow = Preview 'User' ([timespan]::FromDays(2))
$null = $user.Remove('longText')
$missing = Preview 'User' $lifetime
if ($invalidWindow.Fields.Count -or $invalidWindow.Status -notmatch 'no valid certificate lifetime' -or
    $missing.Fields.Count -or $missing.Matches.Count -ne 3 -or $missing.Status -notmatch "Rule 'Final'.*longText")
{
    throw 'An invalid preview displayed partial certificate values or lost the diagnostic.'
}
Write-Output 'Verified preview matches, effective fields, extension flags, validity estimates and failure handling.'

# An append shows its additions when the CA's EKUs are unknown and resolves them after a rule sets the extension.
$ekuOid = '1.3.6.1.4.1.32473.1.5590080.1234567'
$ekuRules = [Xml.Linq.XDocument]::Parse(@"
<CertificateRules>
  <Rule name="Set EKU"><Extension oid="2.5.29.37" encoding="der" critical="true" value="MAoGCCsGAQUFBwMB"/></Rule>
  <Rule name="Add EKU">
    <AddExtendedKeyUsage oid="$ekuOid"/><AddExtendedKeyUsage oid="$ekuOid"/>
    <AddExtendedKeyUsage oid="1.3.6.1.5.5.7.3.1"/>
  </Rule>
  <Template id="Inherited"><Apply rule="Add EKU"/></Template>
  <Template id="Known"><Apply rule="Set EKU"/><Apply rule="Add EKU"/></Template>
  <Template id="Replaced"><Apply rule="Add EKU"/><Apply rule="Set EKU"/></Template>
  <Template id="Remove Last">
    <Apply rule="Set EKU"/><Rule><RemoveExtendedKeyUsage oid="1.3.6.1.5.5.7.3.1"/></Rule>
  </Template>
</CertificateRules>
"@)
$assignments = $bind.Invoke($null, @($ekuRules))
$inherited = (Preview 'Inherited' $lifetime).Fields['Extended Key Usage'][1] -split '\r?\n'
$known = (Preview 'Known' $lifetime).Fields['Extended Key Usage'][1] -split '\r?\n'
$replaced = (Preview 'Replaced' $lifetime).Fields['2.5.29.37'][1]
$expected = 'Add to Existing EKUs', $ekuOid, '1.3.6.1.5.5.7.3.1', 'Inherit criticality (noncritical if new)'
if (($inherited -join ',') -ne ($expected -join ',') -or
    ($known -join ',') -ne "1.3.6.1.5.5.7.3.1,$ekuOid,Critical" -or $replaced -notmatch 'MAoGCCsGAQUFBwMB')
{
    throw 'Preview lost an EKU, reported a duplicate, or ignored the order of EKU actions.'
}
$last = Preview 'Remove Last' $lifetime
if ($last.Fields.Count -ne 0 -or $last.Status -notmatch 'Use Remove Extension to remove the final entry')
{
    throw 'Removing the last EKU silently removed the restriction.'
}
$first = $ekuRules.Descendants([Xml.Linq.XName]'AddExtendedKeyUsage') | Select-Object -First 1
$first.SetAttributeValue([Xml.Linq.XName]'oid', '1.40.1')
$rejected = $false
try { $null = $bind.Invoke($null, @($ekuRules)) }
catch [Management.Automation.MethodInvocationException]
{
    $rejected = $_.Exception.InnerException -is [Xml.Schema.XmlSchemaValidationException]
}
if (!$rejected) { throw 'The rules accepted an invalid EKU OID.' }
Write-Output 'Verified EKU append previews, rule order, long OIDs and OID validation.'

# Show effective lists for known values and changes for an extension the CA will supply.
$typedRules = [Xml.Linq.XDocument]::Parse(@'
<CertificateRules>
  <Template id="Typed"><Rule>
    <SubjectAlternativeName critical="true"><Dns value="keep.example.test"/><Dns value="old.example.test"/>
    </SubjectAlternativeName>
    <AddSubjectAlternativeName><Dns value="KEEP.example.test"/><Email value="new@example.test"/>
    </AddSubjectAlternativeName>
    <RemoveSubjectAlternativeName><Dns value="OLD.example.test"/></RemoveSubjectAlternativeName>
    <KeyUsage operation="set" flags="DigitalSignature KeyAgreement" critical="true"/>
    <KeyUsage operation="add" flags="DecipherOnly"/><KeyUsage operation="remove" flags="DigitalSignature"/>
    <Extension oid="2.5.29.32" encoding="der"
      value="MDowOAYKKwYBBAGB/VkBDTAqMCgGCCsGAQUFBwIBFhxodHRwczovL3BraS5leGFtcGxlLnRlc3QvY3Bz"/>
    <ChangePolicyOid policy="issuance" operation="add" oid="1.3.6.1.4.1.32473.1.13"/>
    <ChangePolicyOid policy="issuance" operation="add" oid="1.3.6.1.4.1.32473.1.14"/>
    <ChangePolicyOid policy="application" operation="remove" oid="1.3.6.1.4.1.32473.1.15"/>
  </Rule></Template>
  <Template id="Invalid Agreement"><Rule>
    <KeyUsage operation="set" flags="DigitalSignature"/>
    <KeyUsage operation="add" flags="EncipherOnly"/>
    <KeyUsage operation="set" flags="DigitalSignature"/>
  </Rule></Template>
  <Template id="Raw Usage"><Rule>
    <Extension oid="2.5.29.15" encoding="der" attribute="usage"/>
    <KeyUsage operation="add" flags="KeyAgreement"/>
  </Rule></Template>
  <Template id="Recreate"><Rule>
    <SubjectAlternativeName critical="false"><Dns value="old.example.test"/></SubjectAlternativeName>
    <RemoveExtension oid="2.5.29.17"/>
    <RemoveSubjectAlternativeName critical="true"><Dns value="old.example.test"/></RemoveSubjectAlternativeName>
    <AddSubjectAlternativeName><Dns value="new.example.test"/></AddSubjectAlternativeName>
  </Rule></Template>
</CertificateRules>
'@)
$assignments = $bind.Invoke($null, @($typedRules))
$typed = (Preview 'Typed' $lifetime).Fields
$names = $typed['Subject Alternative Names'][1]
$usage = $typed['Key Usage'][1] -split '\r?\n'
$issuance = $typed['Issuance Policies'][1] -split '\r?\n'
$application = $typed['Windows Application Policies'][1]
$expectedIssuance = '1.3.6.1.4.1.32473.1.13', '1.3.6.1.4.1.32473.1.14', 'Inherit criticality (noncritical if new)'
if ($names -notmatch 'new@example\.test' -or $names -match 'old\.example\.test' -or
    [regex]::Matches($names, '(?i)keep\.example\.test').Count -ne 1 -or
    ($usage -join ',') -ne 'Key Agreement,Decipher Only,Critical' -or
    ($issuance -join ',') -ne ($expectedIssuance -join ',') -or
    $application -notmatch 'Remove 1\.3\.6\.1\.4\.1\.32473\.1\.15')
{
    throw 'Preview lost names, flags, or policies when applying typed extension edits.'
}
$invalidAgreement = Preview 'Invalid Agreement' $lifetime
if ($invalidAgreement.Fields.Count -ne 0 -or $invalidAgreement.Status -notmatch 'require Key Agreement')
{
    throw 'Preview accepted an encipher-only flag without Key Agreement.'
}
$user['usage'] = [byte[][]]@(, [Convert]::FromBase64String('AwIHgA=='))
$combined = (Preview 'Raw Usage' $lifetime).Fields['Key Usage'][1]
$user['usage'] = [byte[][]]@(, [Convert]::FromBase64String('AwIAAQ=='))
$invalid = Preview 'Raw Usage' $lifetime
if ($combined -notmatch 'Digital Signature' -or $combined -notmatch 'Key Agreement' -or
    $invalid.Fields.Count -or $invalid.Status -notmatch 'require Key Agreement')
{
    throw 'Raw key usage and flag edits did not apply the same validation.'
}
$recreated = (Preview 'Recreate' $lifetime).Fields['Subject Alternative Names'][1]
if ($recreated -notmatch 'new\.example\.test' -or $recreated -notmatch 'Noncritical$')
{
    throw 'Removing an absent name changed the criticality of the recreated SAN.'
}
Write-Output 'Verified typed SAN, key usage and policy projections and invalid usage combinations.'

# The IP SAN must represent the address supplied by the directory without discarding parts of the input.
$addresses = [Xml.Linq.XDocument]::Parse(@'
<CertificateRules>
  <Template id="Network"><Rule>
    <SubjectAlternativeName><Ip attribute="ipHostNumber"/></SubjectAlternativeName>
  </Rule></Template>
</CertificateRules>
'@)
$assignments = $bind.Invoke($null, @($addresses))
$user['ipHostNumber'] = [byte[][]]@([Text.Encoding]::UTF8.GetBytes('192.0.2.1'),
    [Text.Encoding]::UTF8.GetBytes('2001:db8::1'))
$names = (Preview 'Network' $lifetime).Fields['Subject Alternative Names'][1]
if ($names -notmatch '192\.0\.2\.1' -or $names -notmatch '2001:0?db8:')
{
    throw 'A valid IPv4 or IPv6 address was lost from the preview.'
}
foreach ($invalid in '010.1.2.3', '127.1', '[2001:db8::1]:443', 'fe80::1%2')
{
    $user['ipHostNumber'][1] = [Text.Encoding]::UTF8.GetBytes($invalid)
    $result = Preview 'Network' $lifetime
    if ($result.Fields.Count -or $result.Status -notmatch 'IP address')
    {
        throw "The preview did not reject the ambiguous IP address '$invalid'."
    }
}
Write-Output 'Verified IPv4 and IPv6 SANs and rejection of ambiguous address inputs.'

# A replacement applies to every input value. A timed-out expression must withhold all projected changes.
$doc = [Xml.Linq.XDocument]::Parse(@'
<CertificateRules>
  <Rule name="Labels"><Subject name="OrgUnit" attribute="labels" pattern="^HQ-" replacement=""/></Rule>
  <Rule name="Long Match"><Subject name="Title" attribute="longText" pattern="^(a+)+$" replacement="A"/></Rule>
  <Rule name="Expansion"><Subject name="Title" attribute="longText" pattern="." replacement="0123456789abcdef"/></Rule>
  <Template id="Values"><Apply rule="Labels"/></Template>
  <Template id="Timeout"><Apply rule="Labels"/><Apply rule="Long Match"/></Template>
  <Template id="Expansion"><Apply rule="Expansion"/></Template>
</CertificateRules>
'@)
$assignments = $bind.Invoke($null,@($doc))
$user['labels'] = [byte[][]]@([Text.Encoding]::UTF8.GetBytes('HQ-Engineering'),[Text.Encoding]::UTF8.GetBytes('Sales'))
$user['longText'] = [byte[][]]@(, [Text.Encoding]::UTF8.GetBytes(('a' * 4096) + '!'))
$projection = Preview 'Values' $lifetime
if ($projection.Fields['Subject / Organizational Unit'][1] -cne ('Engineering'+[Environment]::NewLine+'Sales'))
{
    throw 'Multivalued regex replacement or nonmatching text was lost.'
}
$timeout = Preview 'Timeout' $lifetime
if ($timeout.Fields.Count -or $timeout.Status -notmatch "Long Match.*timed out")
{
    throw "Unexpected timeout outcome. $($timeout.Status)"
}
$expanded = Preview 'Expansion' $lifetime
if ($expanded.Fields.Count -or $expanded.Status -notmatch '65,536') { throw 'Regex expansion exceeded the text limit.' }
Write-Output 'Verified regex capture limits, empty replacement, multivalued text, and timeout handling.'

# A script receives its declared inputs as JSON and returns changes that are validated like configured actions.
$doc = [Xml.Linq.XDocument]::Parse(@'
<CertificateRules>
  <Rule name="Scripted"><Script userAttributes="mail displayName" requestProperties="RequesterName"><![CDATA[
param($Request)
Write-Host 'Host output'
$block = 'x' * 8192
for ($i = 0; $i -lt 132; $i++)
{
    [Console]::Out.Write($block)
    [Console]::Error.Write($block)
}
@{
    Subject = @{ commonName = $Request.User.displayName[0].Text; OrgUnit = "A`r`nB", 'C' }
    SubjectAlternativeName = @{ Dns = 'a.example.test', 'b.example.test'; Email = $Request.User.mail.Text }
    Extensions = @{ Oid = '1.2.3.6'; Encoding = 'utf8'; Value = $Request.Rule; Critical = $true }
    NotAfter = [datetime]::new(2030, 1, 15, 0, 0, 0, [DateTimeKind]::Utc)
    MaxValidityDays = 30
}
]]></Script></Rule>
  <Rule name="Blank Unit"><Script>@{ Subject = @{ OrgUnit = 'HQ', ' ', 'Sales' } }</Script></Rule>
  <Rule name="Throws"><Script>throw 'Rejected by script'</Script></Rule>
  <Rule name="Country"><Subject name="Country" attribute="department"/></Rule>
  <Rule name="Extra"><Script>@{}; @{}; throw 'Continued after extra output'</Script></Rule>
  <Rule name="Protected"><Script>@{ RemoveExtensions = '2.5.29.19' }</Script></Rule>
  <Rule name="Slow"><Script timeoutSeconds="1">Start-Sleep 30</Script></Rule>
  <Rule name="Child"><Script><![CDATA[
$child = Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -WindowStyle Hidden -PassThru -ArgumentList @(
    '-NoProfile','-NonInteractive','-Command','Start-Sleep -Seconds 15')
@{ Subject = @{ Title = $child.Id } }
]]></Script></Rule>
  <Rule name="Oversize"><Script>@{ Subject = @{ Title = 'x' * 1048576 } }</Script></Rule>
  <Template id="Child"><Apply rule="Child"/></Template>
  <Template id="Oversize"><Apply rule="Oversize"/></Template>
  <Template id="Scripted"><Apply rule="Scripted"/></Template>
  <Template id="Blank Unit"><Rule><MaxValidity days="10"/></Rule><Apply rule="Blank Unit"/></Template>
  <Template id="Throws"><Apply rule="Throws"/></Template>
  <Template id="Extra"><Apply rule="Extra"/></Template>
  <Template id="Country"><Apply rule="Country"/></Template>
  <Template id="Protected"><Apply rule="Protected"/></Template>
  <Template id="Slow"><Apply rule="Slow"/></Template>
</CertificateRules>
'@)
$assignments = $bind.Invoke($null,@($doc))
$name = "Zo$([char]0xEB)"
$user['displayName'] = [byte[][]]@(, [Text.Encoding]::UTF8.GetBytes($name))
$scripted = Preview 'Scripted' $lifetime
$names = $scripted.Fields['Subject Alternative Names'][1]
if ($scripted.Fields['Subject / Common Name'][1] -cne $name -or
    $scripted.Fields['Subject / Common Name'][2] -ne 'Scripted (Script)' -or
    $scripted.Fields['Subject / Organizational Unit'][1] -cne (('A','B','C') -join [Environment]::NewLine) -or
    $names -notmatch 'a\.example\.test' -or $names -notmatch 'b\.example\.test' -or $names -notmatch 'test@example' -or
    $scripted.Fields['1.2.3.6'][1] -cne ('Scripted' + [Environment]::NewLine + 'Critical') -or
    $scripted.Fields['Valid Until (Estimated UTC)'][1] -ne '2030-01-15 00:00:00 UTC')
{
    throw "Script changes were not applied. $($scripted.Status)"
}
$blank = Preview 'Blank Unit' $lifetime
if ($blank.Fields.Count -or $blank.Status -notmatch 'Blank Unit.*nonempty')
{
    throw "An empty subject component was accepted in a script result. $($blank.Status)"
}
$country = Preview 'Country' $lifetime
if ($country.Fields.Count -or $country.Status -notmatch 'two-letter code')
{
    throw "Preview accepted an invalid country from the directory. $($country.Status)"
}
$extra = Preview 'Extra' $lifetime
if ($extra.Fields.Count -or $extra.Status -notmatch 'more than one object')
{
    throw "The script host continued after a second result. $($extra.Status)"
}
$thrown = Preview 'Throws' $lifetime
$protected = Preview 'Protected' $lifetime
$slow = Preview 'Slow' $lifetime
$childRun = Preview 'Child' $lifetime
$childId = [int]$childRun.Fields['Subject / Title'][1]
$child = Get-Process -Id $childId -ErrorAction SilentlyContinue
if ($child -and !$child.WaitForExit(1500)) { throw 'A helper process outlived its policy script.' }
$oversize = Preview 'Oversize' $lifetime
if ($oversize.Fields.Count -or $oversize.Status -notmatch '1 MiB limit')
{
    throw "An oversized structured script reply produced an unexpected result. $($oversize.Status)"
}
if ($thrown.Fields.Count -or $thrown.Status -notmatch "Rule 'Throws'\. Rejected by script" -or
    $protected.Fields.Count -or $protected.Status -notmatch 'CA controls this extension' -or
    $slow.Fields.Count -or $slow.Status -notmatch '1 second timeout')
{
    throw "A failed script produced certificate values. $($thrown.Status) $($protected.Status) $($slow.Status)"
}
Write-Output 'Verified script inputs, UTF-8 round trip, returned changes, script errors, CA checks and timeout.'

# An unsubscribed event needs no template lookup or request sample. Subscribed rules retry inputs independently.
$document = [Xml.Linq.XDocument]::Parse(@'
<ExitRules userAttributes="mail">
  <Rule name="Directory" events="Issued" script="First.ps1"><When attribute="cn" exists="true"/></Rule>
  <Rule name="Always" events="Issued" script="Second.ps1"/>
  <Template id="User"><Apply rule="Directory"/><Apply rule="Always"/></Template>
  <Template id="Lookup" lookupRequestProperty="Subject.CommonName" lookupUserAttribute="cn">
    <Apply rule="Always"/>
  </Template>
</ExitRules>
'@)
$read = $type.GetMethod('Read',$static)
$samples = [Collections.Generic.Dictionary[string,string]]::new()
$skipped = $read.Invoke($null,@($document,'Lookup',$null,$null,$samples,'Pending'))
$partial = $read.Invoke($null,@($document,'User',$null,$null,$samples,'Issued'))
$actions = $type.GetField('Values',$instance).GetValue($partial)
if ($type.GetProperty('RequestFields',$instance).GetValue($skipped).Length -or
    $type.GetProperty('Status',$instance).GetValue($skipped) -notmatch '0 of 0' -or
    $actions.Count -ne 1 -or $actions[0][1] -ne 'Second.ps1')
{
    throw 'Exit preview requested unused inputs or suppressed an independent action.'
}
Write-Output 'Verified event-specific request samples and independent exit rule fallback.'

# Compare potential conflicts with the actual matches for one account.
$document = [Xml.Linq.XDocument]::Parse(@'
<CertificateRules>
  <Rule name="Default"><Subject name="OrgUnit" value="Default"/><MaxValidity days="90"/></Rule>
  <Rule name="Engineering">
    <When attribute="department" equals="Engineering"/>
    <Subject name="OrgUnit" value="Hosts"/><MaxValidity days="30"/>
    <AddSubjectAlternativeName><Dns value="app.example.test"/></AddSubjectAlternativeName>
    <AddExtendedKeyUsage oid="1.3.6.1.5.5.7.3.1"/>
  </Rule>
  <Rule name="Sales">
    <When attribute="department" equals="Sales"/>
    <Subject name="OrgUnit" value="Sales"/>
  </Rule>
  <Rule name="Other Usage">
    <AddSubjectAlternativeName><Dns value="api.example.test"/></AddSubjectAlternativeName>
    <RemoveExtendedKeyUsage oid="1.3.6.1.5.5.7.3.2"/>
  </Rule>
  <Rule name="Remove Names"><RemoveExtension oid="2.5.29.17"/></Rule>
  <Rule name="Start"><NotBefore value="2030-01-05T00:00:00Z"/></Rule>
  <Rule name="End"><NotAfter value="2030-01-05T00:00:00Z"/></Rule>
  <Rule name="First"><UseTemplate id="Machine"/></Rule>
  <Rule name="Second" match="any">
    <When attribute="department" equals="Engineering"/><When attribute="mail" exists="false"/>
    <UseTemplate id="User"/>
  </Rule>
  <Template id="Draft">
    <Apply rule="Default"/><Apply rule="Engineering"/><Apply rule="Sales"/><Apply rule="Other Usage"/>
  </Template>
  <Template id="Overlap">
    <Apply rule="First"/><Apply rule="Second"/><Apply rule="Engineering"/><Apply rule="Remove Names"/>
    <Apply rule="Start"/><Apply rule="End"/>
  </Template>
</CertificateRules>
'@)
$assignments = $bind.Invoke($null, @($document))
$potential = $core.GetType('CertTailor.RuleConflict').GetMethod('Potential',$static)
function Get-Conflicts($template)
{
    $argsForRules = [object[]]::new(1)
    $argsForRules[0] = $assignments[$template]
    foreach ($warning in $potential.Invoke($null, $argsForRules))
    {
        $warning.GetType().GetField('Reason',$instance).GetValue($warning)
    }
}
$draft = @(Get-Conflicts 'Draft')
$overlap = @(Get-Conflicts 'Overlap')
$actual = Preview 'Draft' $lifetime
$invalid = Preview 'Overlap' $lifetime
if ($draft.Count -ne 2 -or $actual.Conflicts.Count -ne 1 -or
    $actual.Fields['Subject / Organizational Unit'][1] -ne 'Hosts' -or
    $overlap.Count -ne 3 -or !($overlap -match 'User.*Machine') -or !($overlap -match '2\.5\.29\.17') -or
    !($overlap -match 'validity window') -or $invalid.Fields.Count -or $invalid.Conflicts.Count -ne 2)
{
    throw "Draft or matched conflicts were incorrect. $draft $overlap $($actual.Status) $($invalid.Status)"
}
Write-Output 'Verified disjoint criteria, ordered replacements, additive edits, template conflicts and date conflicts.'

# An audit must not require inputs declared only by a script or execute that script.
$document = [Xml.Linq.XDocument]::Parse(@'
<CertificateRules auditOnly="true">
  <Rule name="Trial">
    <Script requestProperties="RequestID">throw 'Must not run'</Script>
    <Subject name="OrgUnit" value="Trial"/>
  </Rule>
  <Template id="Draft"><Apply rule="Trial"/></Template>
</CertificateRules>
'@)
$audit = $read.Invoke($null,@($document,'Draft',$null,$null,$samples,'Issued'))
$proposals = $type.GetField('Values',$instance).GetValue($audit)
if ($type.GetProperty('RequestFields',$instance).GetValue($audit).Length -or
    !($proposals | Where-Object { $_[1] -eq 'Trial' }) -or
    !($proposals | Where-Object { $_[1] -match 'Skipped' }))
{
    throw "Audit preview did not isolate the script. $($type.GetProperty('Status',$instance).GetValue($audit))"
}
Write-Output 'Verified audit preview skips scripts and preserves declarative proposals.'

# Trials must not displace enforced values, run scripts, or block each other on a missing sample.
$document = [Xml.Linq.XDocument]::Parse(@'
<CertificateRules>
  <Rule name="Active">
    <Script>@{ Subject = @{ OrgUnit = 'Operations' }; MaxValidityDays = 90 }</Script>
  </Rule>
  <Rule name="Lookup" auditOnly="true">
    <When requestProperty="Subject.Organization" exists="true"/>
    <Subject name="Organization" value="Example"/>
  </Rule>
  <Rule name="Pilot" auditOnly="true">
    <Script requestProperties="RequestID">throw 'Unexpected trial script'</Script>
    <Subject name="OrgUnit" value="Pilot"/><MaxValidity days="30"/>
  </Rule>
  <Template id="Draft"><Apply rule="Lookup"/><Apply rule="Active"/><Apply rule="Pilot"/></Template>
</CertificateRules>
'@)
$mixed = $read.Invoke($null,@($document,'Draft',$null,$null,$samples,'Issued'))
$active = $type.GetField('Values',$instance).GetValue($mixed)
$proposed = $type.GetField('Proposals',$instance).GetValue($mixed)
$trace = $type.GetField('Matches',$instance).GetValue($mixed)
if (($type.GetProperty('RequestFields',$instance).GetValue($mixed) -join ',') -ne 'Subject.Organization' -or
    $trace[0][1] -notmatch 'Error' -or $trace[1][0] -ne 'Active' -or $trace[2][1] -notmatch 'Audit Only' -or
    !($active | Where-Object { $_[1] -eq 'Operations' }) -or
    !($active | Where-Object { $_[1] -eq 'At most 90 days' }) -or
    ($active | Where-Object { $_[2] -eq 'Pilot' }) -or
    !($proposed | Where-Object { $_[1] -match 'Subject.Organization' -and $_[2] -eq 'Lookup' }) -or
    !($proposed | Where-Object { $_[1] -match 'Skipped' -and $_[2] -eq 'Pilot' }) -or
    !($proposed | Where-Object { $_[1] -eq 'Pilot' }) -or
    !($proposed | Where-Object { $_[1] -eq 'At most 30 days' }))
{
    throw "Preview mixed enforced and audit-only rules. $($type.GetProperty('Status',$instance).GetValue($mixed))"
}

# The master switch audits the entire policy once, without changing the saved individual settings.
$samples.Add('Subject.Organization','Example')
$document.Root.SetAttributeValue('auditOnly','true')
$whole = $read.Invoke($null,@($document,'Draft',$null,$null,$samples,'Issued'))
$values = $type.GetField('Values',$instance).GetValue($whole)
if ($type.GetField('Proposals',$instance).GetValue($whole).Count -or
    @($values | Where-Object { $_[1] -match 'Skipped' }).Count -ne 2 -or
    !($values | Where-Object { $_[1] -eq 'Pilot' }) -or ($values | Where-Object { $_[1] -eq 'Operations' }))
{
    throw 'The master audit setting did not apply to all rules.'
}
Write-Output 'Verified per-rule preview, trial failures, script isolation and the all-rules override.'
