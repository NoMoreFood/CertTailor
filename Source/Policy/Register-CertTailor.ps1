[CmdletBinding(DefaultParameterSetName='Register')]
param(
    [Parameter(ParameterSetName='Register')][string]$RulesPath,
    [Parameter(ParameterSetName='Activate')][switch]$Activate,
    [Parameter(ParameterSetName='Restore')][switch]$RestorePolicy,
    [Parameter(ParameterSetName='Change')][switch]$ChangeExit,
    [Parameter(ParameterSetName='Activate')][Parameter(ParameterSetName='Change')][switch]$EnableExit
)

$ErrorActionPreference = 'Stop'
# Use the Framework COM registrar matching the CA service's bitness.
$redirected = [Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess
if ($PSVersionTable.PSEdition -eq 'Core' -or $redirected)
{
    $system = if ($redirected) { 'Sysnative' } else { 'System32' }
    $engine = Join-Path $env:SystemRoot "$system\WindowsPowerShell\v1.0\powershell.exe"
    $arguments = if ($Activate) { '-Activate' } elseif ($RestorePolicy) { '-RestorePolicy' }
                 elseif ($ChangeExit) { '-ChangeExit' } else { '-RulesPath', $RulesPath }
    if ($EnableExit) { $arguments = @($arguments) + '-EnableExit' }
    & $engine -NoProfile -NonInteractive -File $PSCommandPath @arguments
    if ($LASTEXITCODE) { throw 'CertTailor registration failed.' }
    return
}

. (Join-Path $PSScriptRoot 'OperationLog.ps1')
. (Join-Path $PSScriptRoot 'Registration.ps1')
$eventSource = 'CertTailor'
$audit = [ordered]@{
    Component = 'PolicyInstaller'; Operation = $PSCmdlet.ParameterSetName
    OperationId = [guid]::NewGuid(); Step = 'Preflight'; RestartService = $false
}
trap
{
    Write-OperationEvent $eventSource 303 'Registration failed.' $audit Error $_
    break # Propagate the original terminating error to the caller.
}
Write-OperationEvent $eventSource 300 'Module setup started.' $audit

$configuration = Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'
$caName = $configuration.GetValue('Active')
$audit.Authority = $caName
if (-not $caName) { throw 'Register CertTailor on the issuing CA.' }
$policyPath = "$($configuration.Name)\$caName\PolicyModules"
$policy = Get-Item -LiteralPath "Registry::$policyPath"
$module = 'CertTailor.Policy'
$windows = 'CertificateAuthority_MicrosoftDefault.Policy'
$key = "$policyPath\$module"
$marker = 'InstallerPreviousPolicy'
$destination = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'CertTailor'
$rules = Join-Path $destination 'Rules.xml'
$setup = $Activate -or $RestorePolicy -or $ChangeExit
if (!$setup)
{
    if (!$RulesPath) { throw 'Specify the XML configuration with -RulesPath.' }
    $rulesFile = (Get-Item -LiteralPath $RulesPath).FullName
}

# Preserve the installed policy on upgrades. A new CA starts with no assignments.
function Install-Policy
{
    if (!$Activate -and $previous -eq $module -and (Get-Service CertSvc).Status -ne 'Stopped')
    {
        throw 'Stop Certificate Services before updating the active CertTailor installation.'
    }
    $files = 'CertTailor.dll','CertTailor.Editor.exe','CertTailor.Editor.exe.config'
    foreach ($name in $files) { [IO.File]::Copy((Join-Path $PSScriptRoot $name),(Join-Path $stage $name)) }
    if (!$Activate)
    {
        [IO.File]::Copy($rulesFile,"$stage\Rules.xml")
        $files += 'Rules.xml'
    }
    elseif (Test-Path -LiteralPath $rules -PathType Leaf)
    {
        if ([IO.File]::GetAttributes($rules) -band [IO.FileAttributes]::ReparsePoint) { throw "Linked file: $rules" }
        [IO.File]::Copy($rules,"$stage\Rules.xml")
    }
    else
    {
        [IO.File]::WriteAllText("$stage\Rules.xml",'<CertificateRules/>')
        $files += 'Rules.xml'
    }
    $policyType = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes("$stage\CertTailor.dll")).GetType(
        'CertTailor.PolicyModule')
    $audit.Step = 'ValidateRules'
    $policyType::ValidateRules("$stage\Rules.xml")
    Write-OperationEvent $eventSource 302 'Staged policy configuration validated.' $audit
    if ($Activate) { Stop-RegistrationService $audit }
    $audit.Step = 'InstallFiles'
    Publish-StagedFiles $stage $destination $files $filesWritten

    # Seed settings on first registration. Subsequent installs preserve the administrator's policy values.
    $audit.Step = 'RegisterModule'
    Register-ModuleAssembly "$destination\CertTailor.dll" $policyType
    $new = !(Test-Path -LiteralPath "Registry::$key")
    if ($new -or ($Activate -and $previous -ne $module)) { Save-RegistrationKey $key }
    if ($new) { Invoke-RegistrationRegistry @('copy',"$policyPath\$windows",$key,'/s','/f') }
    if (-not [Diagnostics.EventLog]::SourceExists($eventSource))
    {
        Save-RegistrationKey "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\EventLog\Application\$eventSource"
        [Diagnostics.EventLog]::CreateEventSource($eventSource,'Application')
    }
    if ($Activate -and $previous -ne $module)
    {
        [Microsoft.Win32.Registry]::SetValue($key, $marker, $previous)
    }
}

$directory = [IO.Directory]::CreateDirectory($destination)
if ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Linked directory: $destination" }
try
{
    Invoke-Registration $destination 'Rules.xml' {
        $previous = $policy.GetValue('Active')
        if (!$previous) { throw 'Cannot identify the active certificate policy.' }
        $target = $null
        if ($RestorePolicy)
        {
            # Leave a pre-existing policy or a later selection made in the CA console in place.
            $saved = [Microsoft.Win32.Registry]::GetValue($key, $marker, $null)
            if ($saved)
            {
                Save-RegistrationKey $key
                Remove-ItemProperty -LiteralPath "Registry::$key" -Name $marker
                if ($previous -eq $module) { $target = $saved }
            }
        }
        elseif (!$ChangeExit)
        {
            Install-Policy
            if (!$setup) { return }
            $target = $module
        }

        # Leave independent exits alone. Only an explicit feature selection transfers management to setup.
        $exitKey = "$($configuration.Name)\$caName\ExitModules\CertTailor.Exit"
        $disableExit = !$EnableExit -and [Microsoft.Win32.Registry]::GetValue($exitKey,'InstallerManaged',0) -eq 1
        if ($target -and $target -ne $previous)
        {
            if ($RestorePolicy) { Stop-RegistrationService $audit }
            $audit.Step = 'SelectPolicy'
            $audit.Policy = $target
            [Microsoft.Win32.Registry]::SetValue($policyPath, 'Active', $target)
        }
        try
        {
            # Finish the restart inside both registration transactions so either module can roll back.
            if ($EnableExit -or $disableExit)
            {
                $audit.Step = 'ConfigureExit'
                $exitScript = Join-Path $PSScriptRoot 'Register-CertTailorExit.ps1'
                if ($disableExit) { & $exitScript -Disable -Installer $audit }
                else { & $exitScript -Installer $audit }
            }
            else { Start-RegistrationService $audit }
        }
        catch
        {
            if ($target -and $target -ne $previous)
            {
                [Microsoft.Win32.Registry]::SetValue($policyPath, 'Active', $previous)
            }
            throw
        }
    }
}
finally
{
    if ($audit.RestartService -and (Get-Service CertSvc).Status -eq 'Stopped') { Start-Service CertSvc }
}
$audit.Step = 'Complete'
$audit.Destination = $destination
Write-OperationEvent $eventSource 301 'Module setup completed.' $audit
if (!$RestorePolicy -and !$ChangeExit) { "Registered $module for $caName. Rules are installed at $rules." }
