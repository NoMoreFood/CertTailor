param([Parameter(Mandatory)][string]$AssemblyPath)

$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'CT-CHILD' -or (Get-ADDomain -Server localhost).DNSRoot -ne 'branch.ctlab.test')
{
    throw 'Run the catalog availability check on the isolated child domain controller.'
}
$exe = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
if ([IO.Path]::GetFileName($exe) -ne 'powershell.exe') { throw 'Use a separate Windows PowerShell process.' }
. (Join-Path $PSScriptRoot Enrollment.ps1)
$core = [Reflection.Assembly]::LoadFrom($AssemblyPath)
$type = $core.GetType('CertTailor.DirectoryLookup')
$flags = [Reflection.BindingFlags]'Instance,NonPublic'
$gc = $type.GetConstructors($flags)[0].Invoke(@($true))
$dc = $type.GetConstructors($flags)[0].Invoke(@($false))
$find = $type.GetMethod('FindUsers', $flags)
$term = @('ctcatalog')
if ($find.Invoke($gc, $term).Item1.Count -ne 2) { throw 'Both forest fixtures must be visible before the outage.' }

# Limit the temporary block to this guest's test executable and the catalog port. Domain LDAP stays available.
$name = 'CertTailor-CatalogTest-' + [guid]::NewGuid().ToString('N')
$null = New-NetFirewallRule -Name $name -DisplayName $name -Direction Outbound -Action Block `
    -Program $exe -Protocol TCP -RemotePort 3268 -Profile Any
try
{
    $offline = $false
    try { $null = $find.Invoke($gc, $term) }
    catch
    {
        $errorCause = $_.Exception.GetBaseException()
        $offline = $errorCause -is [DirectoryServices.Protocols.LdapException] -and $errorCause.ErrorCode -in 81,85,91
        if (!$offline) { throw }
    }
    Assert-Lab $offline 'An unavailable catalog produces a lookup error'
    Assert-Lab ($find.Invoke($dc, $term).Item1.Count -eq 1) 'Domain mode stays usable during a catalog outage'
}
finally { Remove-NetFirewallRule -Name $name }
Assert-Lab ($find.Invoke($gc, $term).Item1.Count -eq 2) 'Forest searches recover when the catalog is reachable again'
