param([string]$RegisterDll)

if ($RegisterDll)
{
    $ErrorActionPreference = 'Stop'
    $assembly = [Reflection.Assembly]::LoadFrom($RegisterDll)
    $registrar = [Runtime.InteropServices.RegistrationServices]::new()
    if (!$registrar.RegisterAssembly($assembly,[Runtime.InteropServices.AssemblyRegistrationFlags]::SetCodeBase))
    {
        throw "COM registration found no class in $RegisterDll."
    }
    return
}

function Invoke-RegistrationRegistry([string[]]$Arguments)
{
    # Registry tools can write success messages on stderr under Windows PowerShell remoting.
    $ErrorActionPreference = 'Continue'
    $message = & reg.exe @Arguments 2>&1
    if ($LASTEXITCODE) { throw "Registry $($Arguments[0]) failed. $message" }
}

function Open-RegistrationLock([string]$Install, [string]$RulesName)
{
    $path = Join-Path $Install "$RulesName.CertTailor.lock"
    [IO.FileStream]::new($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None,1,
        [IO.FileOptions]::DeleteOnClose)
}

# A combined MSI change takes one outage. A CA left stopped by its administrator stays stopped.
function Stop-RegistrationService([Collections.IDictionary]$State)
{
    $service = Get-Service CertSvc
    if ($service.Status -eq 'Stopped') { return }
    if ($service.Status -ne 'Running') { throw 'Wait for Certificate Services to finish changing state.' }
    $State.Step = 'StopService'
    $State.RestartService = $true
    Stop-Service CertSvc
}

function Start-RegistrationService([Collections.IDictionary]$State)
{
    if (!$State.RestartService) { return }
    $State.Step = $audit.Step = 'StartService'
    try
    {
        # The service can report Running before the CA accepts requests.
        Start-Service CertSvc
        $until = [DateTime]::UtcNow.AddSeconds(45)
        do
        {
            & "$env:SystemRoot\System32\certutil.exe" -config "$env:COMPUTERNAME\$($State.Authority)" -ping *> $null
            if (!$LASTEXITCODE) { return }
            Start-Sleep -Milliseconds 500
        } while ((Get-Service CertSvc).Status -eq 'Running' -and [DateTime]::UtcNow -lt $until)
        throw 'Certificate Services did not accept requests after the module change.'
    }
    catch
    {
        # Release the new assemblies before registration rolls back the files and COM registrations.
        if ((Get-Service CertSvc).Status -ne 'Stopped') { Stop-Service CertSvc }
        throw
    }
}

# Both installers hold the editor's configuration lock through publication and recovery.
function Invoke-Registration([string]$Install, [string]$RulesName, [scriptblock]$InstallModule)
{
    $configLock = Open-RegistrationLock $Install $RulesName
    $stage = Join-Path $Install ([guid]::NewGuid().ToString('N'))
    $filesWritten = [Collections.Generic.List[string]]::new()
    $registryChanges = [Collections.Generic.List[object]]::new()
    $dispatcherLock = $pausedDispatcher = $null
    $cleanup = $true
    try
    {
        $null = [IO.Directory]::CreateDirectory($stage)
        . $InstallModule
    }
    catch
    {
        Write-OperationEvent $eventSource 305 'Restoring the installation after registration failed.' $audit Warning $_
        $failures = [Collections.Generic.List[string]]::new()
        for ($i = $registryChanges.Count - 1; $i -ge 0; $i--)
        {
            $change = $registryChanges[$i]
            try
            {
                $exists = Test-Path -LiteralPath "Registry::$($change.Key)"
                if ($change.Backup)
                {
                    if (!$exists) { Invoke-RegistrationRegistry @('add',$change.Key,'/f') }
                    Invoke-RegistrationRegistry @('restore',$change.Key,$change.Backup)
                }
                elseif ($exists) { Invoke-RegistrationRegistry @('delete',$change.Key,'/f') }
            }
            catch { $failures.Add($_.Exception.Message) }
        }
        foreach ($failure in (Restore-StagedFiles $stage $Install $filesWritten)) { $failures.Add($failure) }
        if ($pausedDispatcher)
        {
            try { $pausedDispatcher.Enabled = $true }
            catch { $failures.Add($_.Exception.Message) }
        }
        if ($failures.Count)
        {
            $cleanup = $false
            throw "Registration failed: $($_.Exception.Message) Recovery files: $stage. $($failures -join ' ')"
        }
        throw
    }
    finally
    {
        if ($dispatcherLock) { $dispatcherLock.Dispose() }
        $configLock.Dispose()
        if ([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($stage)) -ne $Install) { throw 'Invalid staging path.' }
        if ($cleanup -and [IO.Directory]::Exists($stage)) { Remove-Item -LiteralPath $stage -Recurse -Force }
    }
}

function Publish-StagedFiles([string]$Stage, [string]$Destination, [string[]]$Names,
    [Collections.Generic.List[string]]$Written)
{
    # Check each destination before replacing any files.
    foreach ($name in $Names)
    {
        $path = Join-Path $Destination $name
        if ([IO.Directory]::Exists($path)) { throw "Expected a file at $path." }
        if (![IO.File]::Exists($path)) { continue }
        if ([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint) { throw "Linked file: $path" }
        try { [IO.File]::Open($path,'Open','ReadWrite','None').Dispose() }
        catch [IO.IOException] { throw "Close the programs using $path." }
    }
    foreach ($name in $Names)
    {
        $source = Join-Path $stage $name
        $target = Join-Path $Destination $name
        if ([IO.File]::Exists($target)) { [IO.File]::Replace($source,$target,($source + '.bak')) }
        else { [IO.File]::Move($source,$target) }
        $Written.Add($name)
    }
}

function Restore-StagedFiles([string]$Stage, [string]$Destination, [Collections.Generic.List[string]]$Written)
{
    for ($i = $Written.Count - 1; $i -ge 0; $i--)
    {
        $name = $Written[$i]
        $target = Join-Path $Destination $name
        $backup = Join-Path $stage ($name + '.bak')
        try
        {
            if ([IO.File]::Exists($backup))
            {
                [IO.File]::Replace($backup,$target,[Management.Automation.Language.NullString]::Value)
            }
            else { [IO.File]::Delete($target) }
        }
        catch { $_.Exception.Message }
    }
}

function Save-RegistrationKey([string]$Path)
{
    $backup = $null
    if (Test-Path -LiteralPath "Registry::$Path")
    {
        $backup = Join-Path $stage ("Registry{0}.hiv" -f $registryChanges.Count)
        Invoke-RegistrationRegistry @('save',$Path,$backup,'/y')
    }
    $registryChanges.Add(@{Key=$Path; Backup=$backup})
}

function Register-ModuleAssembly([string]$Dll, [type]$ModuleType)
{
    $classes = 'HKEY_LOCAL_MACHINE\SOFTWARE\Classes'
    Save-RegistrationKey "$classes\CLSID\$($ModuleType.GUID.ToString('B'))"
    Save-RegistrationKey "$classes\$([Runtime.InteropServices.Marshal]::GenerateProgIdForType($ModuleType))"
    # The short-lived Framework registrar releases the installed assembly before a rollback can need it.
    $script = Join-Path $PSScriptRoot 'Registration.ps1'
    & (Join-Path $PSHOME 'powershell.exe') -NoProfile -NonInteractive -File $script -RegisterDll $Dll
    if ($LASTEXITCODE) { throw "COM registration failed for $Dll." }
}
