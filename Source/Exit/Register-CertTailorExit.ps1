<#
.SYNOPSIS
Installs the independent CertTailor exit module and its PowerShell action dispatcher on this CA.
.DESCRIPTION
The dispatcher runs action scripts as Local Service, or as the managed service account named by the serviceAccount
attribute of the rules. This CA must be permitted to retrieve that account's password.
.EXAMPLE
.\Register-CertTailorExit.ps1 -RulesPath .\ExitRules.example.xml -ScriptsPath .\Scripts
.EXAMPLE
.\Register-CertTailorExit.ps1 -Disable
#>
[CmdletBinding(DefaultParameterSetName='Install')]
param(
    [Parameter(Mandatory,ParameterSetName='Install')][string]$RulesPath,
    [Parameter(ParameterSetName='Install')][string]$ScriptsPath,
    [Parameter(Mandatory,ParameterSetName='Disable')][switch]$Disable,
    [Parameter(Mandatory,ParameterSetName='Setup')][Parameter(ParameterSetName='Disable')]
    [Collections.IDictionary]$Installer
)

$ErrorActionPreference = 'Stop'
if (!$ScriptsPath) { $ScriptsPath = Join-Path $PSScriptRoot 'Scripts' }
$redirected = [Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess
if ($PSVersionTable.PSEdition -eq 'Core' -or $redirected)
{
    $system = if ($redirected) { 'Sysnative' } else { 'System32' }
    $native = "$env:SystemRoot\$system\WindowsPowerShell\v1.0\powershell.exe"
    $arguments = if ($Disable) { @('-Disable') } else { @('-RulesPath',$RulesPath,'-ScriptsPath',$ScriptsPath) }
    & $native -NoProfile -NonInteractive -File $PSCommandPath @arguments
    if ($LASTEXITCODE) { throw 'Exit module registration failed.' }
    return
}

. (Join-Path $PSScriptRoot 'OperationLog.ps1')
. (Join-Path $PSScriptRoot 'Registration.ps1')
$eventSource = 'CertTailorExit'
$audit = [ordered]@{
    Component = 'ExitInstaller'; Operation = $(if ($Disable) { 'Disable' } else { 'Install' })
    OperationId = [guid]::NewGuid(); Step = 'Preflight'
}
trap
{
    Write-OperationEvent $eventSource 303 'Registration failed.' $audit Error $_
    break # Propagate the original terminating error to the caller.
}
Write-OperationEvent $eventSource 300 'Registration started.' $audit

if (!$Disable -and !$Installer)
{
    $RulesPath = (Get-Item -LiteralPath $RulesPath).FullName
    $ScriptsPath = (Get-Item -LiteralPath $ScriptsPath).FullName
}
$config = Get-Item 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'
$ca = $config.GetValue('Active')
$audit.Authority = $ca
if (!$ca) { throw 'Run registration on the issuing CA.' }
$key = "$($config.Name)\$ca\ExitModules"
$module = 'CertTailor.Exit'
$moduleKey = "$key\$module"
$task = 'CertTailor Exit Actions'
$parent = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'CertTailor'
$install = Join-Path $parent 'Exit'
function Get-ActiveExits { [Microsoft.Win32.Registry]::GetValue($key,'Active',$null) | Where-Object { $_ } }

function Get-DispatcherTask
{
    $scheduler = New-Object -ComObject Schedule.Service
    $scheduler.Connect()
    try { $scheduler.GetFolder('\').GetTask($task) }
    catch { if ($_.Exception.GetBaseException().HResult -ne -2147024894) { throw } } # File not found.
}

if ($Disable)
{
    $configLock = if ([IO.Directory]::Exists($install)) { Open-RegistrationLock $install 'ExitRules.xml' }
    try
    {
        $registered = Get-DispatcherTask
        $enabled = $registered -and $registered.Enabled
        $active = @(Get-ActiveExits)
        if ($Installer) { Stop-RegistrationService $Installer }
        if ($enabled) { $registered.Enabled = $false }
        try
        {
            if ($active -contains $module)
            {
                [Microsoft.Win32.Registry]::SetValue($key,'Active',[string[]]@($active -ne $module),'MultiString')
            }
            if ($Installer)
            {
                Remove-ItemProperty -LiteralPath "Registry::$moduleKey" -Name InstallerManaged
                Start-RegistrationService $Installer
            }
        }
        catch
        {
            if ($enabled) { $registered.Enabled = $true }
            if ($Installer)
            {
                [Microsoft.Win32.Registry]::SetValue($key,'Active',[string[]]$active,'MultiString')
                [Microsoft.Win32.Registry]::SetValue($moduleKey,'InstallerManaged',1)
            }
            throw
        }
    }
    finally { if ($configLock) { $configLock.Dispose() } }
    Write-OperationEvent $eventSource 304 'Exit module and dispatcher disabled.' $audit
    if (!$Installer)
    {
        "Disabled $module. Restart Certificate Services to stop receiving events. Queued files are retained."
    }
    return
}

# Program Files owns both executable paths. The dispatcher account receives queue access after publishing.
$audit.Step = 'PrepareDirectories'
$scripts = Join-Path $install 'Scripts'
$queue = Join-Path $install 'Queue'
foreach ($dir in $parent,$install,$scripts,$queue,"$queue\Pending","$queue\Failed")
{
    $item = [IO.Directory]::CreateDirectory($dir)
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Linked directory: $dir" }
}

Invoke-Registration $install 'ExitRules.xml' {
    if (!$Installer -and @(Get-ActiveExits) -contains $module -and (Get-Service CertSvc).Status -ne 'Stopped')
    {
        throw 'Stop Certificate Services before updating the active exit module.'
    }
    $null = [IO.Directory]::CreateDirectory("$stage\Scripts")
    # Validate the exact scripts and XML that will be published.
    $audit.Step = 'StageAndValidate'
    $dll = 'CertTailor.Exit.dll'
    $worker = 'Invoke-CertTailorExit.ps1'
    $editor = @('CertTailor.Editor.exe','CertTailor.Editor.exe.config','CertTailor.dll')
    $files = @($dll,$worker,'OperationLog.ps1') + $editor
    foreach ($file in $files)
    {
        [IO.File]::Copy((Join-Path $PSScriptRoot $file),(Join-Path $stage $file))
    }
    if ($Installer)
    {
        # Validate existing rules and scripts without replacing them. New installs have no subscriptions.
        $RulesPath = Join-Path $install 'ExitRules.xml'
        $ScriptsPath = $scripts
    }
    if ($Installer -and !(Test-Path -LiteralPath $RulesPath))
    {
        [IO.File]::WriteAllText("$stage\ExitRules.xml",'<ExitRules/>')
        $files += 'ExitRules.xml'
    }
    else
    {
        if ([IO.File]::GetAttributes($RulesPath) -band [IO.FileAttributes]::ReparsePoint)
        { throw "Linked file: $RulesPath" }
        [IO.File]::Copy($RulesPath,"$stage\ExitRules.xml")
        if (!$Installer) { $files += 'ExitRules.xml' }
    }
    $scriptFiles = @(Get-ChildItem -LiteralPath $ScriptsPath -Filter '*.ps1' -File -Force)
    $sample = 'Write-CertificateEvent.ps1'
    if ($Installer -and !(Test-Path -LiteralPath "$scripts\$sample"))
    {
        $scriptFiles += Get-Item -LiteralPath "$PSScriptRoot\$sample"
        $files += "Scripts\$sample"
    }
    foreach ($file in $scriptFiles)
    {
        if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Linked script: $($file.Name)" }
        if (!$Installer) { $files += "Scripts\$($file.Name)" }
        $target = Join-Path "$stage\Scripts" $file.Name
        [IO.File]::Copy($file.FullName,$target)
        $errors = $null
        $null = [Management.Automation.Language.Parser]::ParseFile($target,[ref]$null,[ref]$errors)
        if ($errors) { throw $errors[0].Message }
    }
    $type = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes("$stage\$dll")).GetType('CertTailor.ExitModule')
    $type::ValidateRules("$stage\ExitRules.xml","$stage\Scripts")
    $audit.Scripts = $scriptFiles.Count
    Write-OperationEvent $eventSource 302 'Staged exit configuration and scripts validated.' $audit
    $audit.Step = 'InstallFiles'

    # PowerShell opens the signed scripts before taking the queue lock. Let that entire instance finish.
    $registered = Get-DispatcherTask
    if ($registered -and $registered.Enabled)
    {
        $registered.Enabled = $false
        $pausedDispatcher = $registered
    }
    $until = [DateTime]::UtcNow.AddMinutes(3)
    do
    {
        if (!$registered -or !$registered.GetInstances(0).Count)
        {
            try
            {
                $dispatcherLock = [IO.File]::Open("$queue\Pending\.dispatcher.lock",'OpenOrCreate','ReadWrite','None')
                break
            }
            catch [IO.IOException] { if (($_.Exception.HResult -band 0xffff) -notin 32,33) { throw } }
        }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $until)
    if (!$dispatcherLock) { throw 'The exit dispatcher is still busy. Retry after the current batch finishes.' }
    if ($Installer) { Stop-RegistrationService $Installer }
    Publish-StagedFiles $stage $install $files $filesWritten

    # Add an independent exit without replacing another module's registration.
    $audit.Step = 'RegisterModule'
    Register-ModuleAssembly "$install\$dll" $type
    $new = !(Test-Path -LiteralPath "Registry::$moduleKey")
    if ($new -or $Installer) { Save-RegistrationKey $moduleKey }
    if ($new) { Invoke-RegistrationRegistry @('add',$moduleKey,'/f') }
    if ($Installer) { [Microsoft.Win32.Registry]::SetValue($moduleKey,'InstallerManaged',1) }
    foreach ($provider in 'CertTailorExit','CertTailor')
    {
        if (![Diagnostics.EventLog]::SourceExists($provider))
        {
            Save-RegistrationKey "HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\EventLog\Application\$provider"
            [Diagnostics.EventLog]::CreateEventSource($provider,'Application')
        }
    }
    $audit.Step = 'RegisterDispatcher'
    $engine = [Security.SecurityElement]::Escape((Join-Path $PSHOME 'powershell.exe'))
    $bootstrap = [Security.SecurityElement]::Escape("$install\$worker")
    $start = [DateTime]::Now.AddMinutes(1).ToString('yyyy-MM-ddTHH:mm:ss')
    $xml = @"
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <EventTrigger>
      <Enabled>true</Enabled>
      <Subscription><![CDATA[<QueryList><Query Id="0" Path="Application"><Select Path="Application">
        *[System[Provider[@Name='CertTailorExit'] and EventID=200]]
      </Select></Query></QueryList>]]></Subscription>
    </EventTrigger>
    <TimeTrigger>
      <Repetition><Interval>PT1M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition>
      <StartBoundary>$start</StartBoundary><Enabled>true</Enabled>
    </TimeTrigger>
  </Triggers>
  <Principals>
    <Principal id="Worker"><UserId>S-1-5-19</UserId><RunLevel>LeastPrivilege</RunLevel></Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable><ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
  </Settings>
  <Actions Context="Worker"><Exec>
    <Command>$engine</Command><Arguments>-NoProfile -NonInteractive -File "$bootstrap"</Arguments>
  </Exec></Actions>
</Task>
"@
    $type::ConfigureDispatcher($install,$xml,[Action]{
        $active = @(Get-ActiveExits)
        if ($active -notcontains $module)
        {
            [Microsoft.Win32.Registry]::SetValue($key,'Active',[string[]]($active + $module),'MultiString')
        }
        if ($Installer)
        {
            try { Start-RegistrationService $Installer }
            catch
            {
                [Microsoft.Win32.Registry]::SetValue($key,'Active',[string[]]$active,'MultiString')
                throw
            }
        }
    })
}
$audit.Step = 'Complete'
$audit.Destination = $install
Write-OperationEvent $eventSource 301 'Exit module, rules, scripts and dispatcher installed.' $audit
if (!$Installer) { "Registered $module on $ca. Restart Certificate Services to load $install\ExitRules.xml." }
