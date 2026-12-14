param()

$ErrorActionPreference = 'Stop'
$domain = Get-ADDomain -Server localhost
$child = $domain.DNSRoot -eq 'branch.ctlab.test' -and $env:COMPUTERNAME -eq 'CT-CHILD'
if (!$child -and !($domain.DNSRoot -eq 'ctlab.test' -and $env:COMPUTERNAME -eq 'CT-CA'))
{
    throw 'Run fixture setup on a CertTailor validation domain controller.'
}

# Seed enough expired accounts to test both the picker limit and a GC page containing other domains.
$name = 'CertTailor Picker Fixtures'
$ou = "OU=$name,$($domain.DistinguishedName)"
if (!(Get-ADOrganizationalUnit -LDAPFilter "(ou=$name)" -SearchBase $domain.DistinguishedName -Server localhost))
{
    New-ADOrganizationalUnit -Name $name -Path $domain.DistinguishedName -Server localhost
}
$existing = @(Get-ADUser -Filter * -SearchBase $ou -Server localhost | ForEach-Object SamAccountName)
$count = if ($child) { 52 } else { 1 }
for ($i = 1; $i -le $count; $i++)
{
    $sam = 'ctpage' + $i.ToString('D3')
    if ($existing -contains $sam) { continue }
    $password = ConvertTo-SecureString ('Ct!' + [guid]::NewGuid().ToString('N')) -AsPlainText -Force
    $given = if ($i -le 50) { 'ctexact' } else { 'Overflow' }
    New-ADUser -Name $sam -SamAccountName $sam -GivenName $given -Path $ou -Server localhost -Enabled $true `
        -UserPrincipalName "$sam@$($domain.DNSRoot)" -AccountExpirationDate ([datetime]::Today.AddDays(-1)) `
        -AccountPassword $password
}
if (!$child)
{
    foreach ($group in 'CertTailor Forest Review','CertTailor Other')
    {
        if (!(Get-ADGroup -LDAPFilter "(cn=$group)" -SearchBase $ou -Server localhost))
        {
            New-ADGroup -Name $group -Path $ou -Server localhost -GroupCategory Distribution -GroupScope DomainLocal
        }
    }

    # A backdated KDS key lets this single-DC lab issue the exit worker's managed password immediately.
    if (!(Get-KdsRootKey)) { $null = Add-KdsRootKey -EffectiveTime ([datetime]::Now.AddHours(-10)) }
    if (!(Get-ADServiceAccount -LDAPFilter '(sAMAccountName=CTExitWorker$)' -Server localhost))
    {
        New-ADServiceAccount -Name CTExitWorker -DNSHostName 'CTExitWorker.ctlab.test' -Server localhost `
            -PrincipalsAllowedToRetrieveManagedPassword (Get-ADComputer $env:COMPUTERNAME -Server localhost)
    }
    return
}

# A universal distribution group gives the catalog a real linked value with no authorization privileges.
$group = 'CertTailor Catalog Group'
$groupDN = "CN=$group,$ou"
if (!(Get-ADGroup -LDAPFilter "(cn=$group)" -SearchBase $ou -Server localhost))
{
    New-ADGroup -Name $group -SamAccountName CTCatalogFixture -Path $ou -Server localhost `
        -GroupCategory Distribution -GroupScope Universal
}
$user = Get-ADUser ctcatalog -Server localhost -Properties memberOf
if ($user.memberOf -notcontains $groupDN) { Add-ADGroupMember $groupDN $user -Server localhost }
$nested = 'CertTailor Nested'
if (!(Get-ADGroup -LDAPFilter "(cn=$nested)" -SearchBase $ou -Server localhost))
{
    New-ADGroup -Name $nested -Path $ou -Server localhost -GroupCategory Distribution -GroupScope Universal
}
$parent = Get-ADGroup "CN=$nested,$ou" -Properties member -Server localhost
if ($parent.member -notcontains $groupDN) { Add-ADGroupMember $parent $groupDN -Server localhost }
$special = 'CertTailor (Review)'
if (!(Get-ADGroup -Filter { Name -eq $special } -SearchBase $ou -Server localhost))
{
    New-ADGroup -Name $special -Path $ou -Server localhost -GroupCategory Distribution -GroupScope Universal
}
$escaped = Get-ADGroup "CN=$special,$ou" -Properties member -Server localhost
if ($escaped.member -notcontains $parent.DistinguishedName) { Add-ADGroupMember $escaped $parent -Server localhost }
Set-ADUser "CN=ctpage001,$ou" -EmployeeID LookupDuplicate -Server localhost
Set-ADUser "CN=ctpage002,$ou" -EmployeeID LookupDuplicate -Server localhost
Set-ADUser "CN=ctpage003,$ou" -EmployeeID LookupOther -Server localhost

# Task Scheduler uses this unprivileged account's network token for actual branch enrollment.
$tmp = Join-Path $env:TEMP ('CertTailor-Rights-' + [guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $tmp
try
{
    $inf = Join-Path $tmp Rights.inf
    & secedit.exe /export /cfg $inf /areas USER_RIGHTS /quiet | Out-Null
    if ($LASTEXITCODE) { throw 'Could not read the branch guest logon rights.' }
    $rule = Get-Content -LiteralPath $inf | Where-Object { $_ -match '^SeBatchLogonRight\s*=' }
    $accounts = @((($rule -split '=',2)[-1] -split ',').Trim() | Where-Object { $_ })
    $sid = '*' + $user.SID.Value
    if ($accounts -contains $sid) { return }
    $rule = 'SeBatchLogonRight = ' + (($accounts + $sid) -join ',')
    $policy = '[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1',
        '[Privilege Rights]', $rule
    Set-Content -LiteralPath $inf -Value $policy -Encoding Unicode
    & secedit.exe /configure /db (Join-Path $tmp Rights.sdb) /cfg $inf /areas USER_RIGHTS /quiet | Out-Null
    if ($LASTEXITCODE) { throw 'Could not grant batch logon to the branch enrollment fixture.' }
}
finally
{
    Get-ChildItem -LiteralPath $tmp -File | Remove-Item -Force
    Remove-Item -LiteralPath $tmp
}
