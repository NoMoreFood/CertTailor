param([Parameter(Mandatory)][string]$Release)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot Enrollment.ps1)
Add-Type -AssemblyName System.Xml.Linq
$core = [Reflection.Assembly]::LoadFrom((Join-Path $Release 'CertTailor.dll'))
$flags = [Reflection.BindingFlags]'Instance,NonPublic'
$static = [Reflection.BindingFlags]'Static,NonPublic'
$type = $core.GetType('CertTailor.DirectoryLookup')
$ruleFile = $core.GetType('CertTailor.RuleFile')
$bind = $ruleFile.GetMethod('Bind', $static)
$setting = $ruleFile.GetMethod('UsesGlobalCatalog', $static)
$reader = $type.GetMethod('ReadRuleUser', $flags)

foreach ($value in '', ' useGlobalCatalog="false"', ' useGlobalCatalog="true"',
    ' useGlobalCatalog="0"', ' useGlobalCatalog="1"')
{
    $doc = [Xml.Linq.XDocument]::Parse("<CertificateRules$value/>")
    $null = $bind.Invoke($null, @($doc))
    if ($setting.Invoke($null, @($doc)) -ne ($value -match 'true|1')) { throw "Incorrect setting $value." }
}
Assert-Lab $true 'Existing XML and all XML boolean forms select the expected lookup mode'
$rejected = $false
try { $null = $bind.Invoke($null, @([Xml.Linq.XDocument]::Parse('<CertificateRules useGlobalCatalog="yes"/>'))) }
catch { $rejected = $true }
Assert-Lab $rejected 'Invalid directory configuration is rejected'

foreach ($gc in $false, $true)
{
    $lookup = $type.GetConstructors($flags)[0].Invoke(@($gc))
    $label = if ($gc) { 'GC' } else { 'DC' }
    $find = $type.GetMethod('FindUsers', $flags)
    # The picker and native requester lookup must resolve the same machine principal, including its primary group.
    foreach ($account in 'CT-CA$', 'CTExitWorker$')
    {
        $name = "CTLAB\$account"
        $computer = $find.Invoke($lookup, @($name)).Item1
        $resolved = $type.GetMethod('ResolveRequester',$flags).Invoke($lookup, @($name))
        $primary = if ($account -eq 'CT-CA$') { 'Domain Controllers' } else { 'Domain Computers' }
        $group = "CN=$primary,CN=Users,DC=ctlab,DC=test"
        $matched = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $argsForRead = @($resolved, [string[]]@('dNSHostName','objectClass'), 'sAMAccountName', $account,
            [string[]]@($group), $matched, $null)
        $values = $reader.Invoke($lookup, $argsForRead)
        $dns = [Text.Encoding]::UTF8.GetString($values['dNSHostName'][0])
        Assert-Lab ($computer.Count -eq 1 -and $computer[0].ToString().Contains($account) -and
            $matched.Contains($group) -and $dns -eq ($account.TrimEnd('$') + '.ctlab.test')) `
            "$label $account account lookup, DNS and primary membership"
    }
    $all = $find.Invoke($lookup, @('ctcatalog'))
    Assert-Lab ($all.Item1.Count -eq (1 + [int]$gc)) "$label unqualified search scope"
    $parent = $find.Invoke($lookup, @('CTLAB\ctcatalog')).Item1
    $child = $find.Invoke($lookup, @('CTBRANCH\ctcatalog')).Item1
    Assert-Lab ($parent.Count -eq 1 -and $child.Count -eq 1 -and
        $parent[0].ToString().Contains('ctcatalog@ctlab.test') -and
        $child[0].ToString().Contains('ctcatalog@branch.ctlab.test')) "$label qualified same-name accounts"
    $few = $find.Invoke($lookup, @('CTLAB\ctpage'))
    $exact = $find.Invoke($lookup, @('CTBRANCH\ctexact'))
    $many = $find.Invoke($lookup, @('CTBRANCH\ctpage'))
    Assert-Lab ($few.Item1.Count -eq 1 -and !$few.Item2 -and
        $exact.Item1.Count -eq 50 -and !$exact.Item2 -and
        $many.Item1.Count -eq 50 -and $many.Item2) "$label picker limit counts only users in the requested domain"
    $page = $find.Invoke($lookup, @('ctpage'))
    Assert-Lab ($page.Item2 -eq $gc -and $page.Item1.Count -eq $(if ($gc) { 50 } else { 1 })) `
        "$label unqualified paging follows the directory search scope"
    Assert-Lab ($find.Invoke($lookup, @('Guest')).Item1.Count -eq 0 -and
        $find.Invoke($lookup, @('*')).Item1.Count -eq 0) "$label disabled users and literal wildcard"
    $argsForRead = @($child[0], [string[]]@('mail'), $null, $null, [string[]]@(), $null, $null)
    $values = $reader.Invoke($lookup, $argsForRead)
    $route = if ($gc) { 'Global catalog' } else { 'Domain controller' }
    Assert-Lab ([Text.Encoding]::UTF8.GetString($values['mail'][0]) -eq 'ctcatalog@branch.ctlab.test' -and
        $argsForRead[6].StartsWith($route)) "$label replicated attribute read from selected endpoint"
    $argsForRead[1] = [string[]]@('department','employeeID','carLicense')
    $values = $reader.Invoke($lookup, $argsForRead)
    $complete = [Text.Encoding]::UTF8.GetString($values['employeeID'][0]) -eq 'BR-42' -and
        [Text.Encoding]::UTF8.GetString($values['department'][0]) -eq 'Engineering' -and
        !$values.ContainsKey('carLicense') -and $argsForRead[6] -like '*ct-child.branch.ctlab.test'
    Assert-Lab $complete "$label nonreplicated and absent attributes verified on the object domain"
    $argsForRead[1] = [string[]]@('memberOf')
    $groups = $reader.Invoke($lookup, $argsForRead)
    $names = @($groups['memberOf'] | ForEach-Object { [Text.Encoding]::UTF8.GetString($_) })
    Assert-Lab ($names -like 'CN=CertTailor Catalog Group,*' -and
        $argsForRead[6] -like 'Domain controller ct-child.branch.ctlab.test') "$label linked group uses a full replica"
    $list = $type.GetMethod('ListTemplates', $flags).Invoke($lookup, @())
    $template = $type.GetMethod('ReadTemplate', $flags)
    $name = $template.Invoke($lookup, @('User'))
    $oid = $template.Invoke($lookup, @($name.Item2))
    Assert-Lab ($list -contains 'User' -and $list -contains 'EFS' -and $oid.Item1 -eq 'User' -and
        $oid.Item2 -eq $name.Item2 -and $oid.Item3.TotalDays -ge 90) "$label forest templates by name, OID and lifetime"
}
