[CmdletBinding()]
param([guid]$AttemptId = [guid]::Empty)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'OperationLog.ps1')
$source = 'CertTailorExit'
$pending = Join-Path $PSScriptRoot 'Queue\Pending'
$failed = Join-Path $PSScriptRoot 'Queue\Failed'
$jobPattern = '\A[0-9]{19}-[0-9a-f]{32}-[0-9]{4,}\.json\z'

function Get-ActionFields($job, $attempt)
{
    [ordered]@{
        Component = 'Dispatcher'
        Authority = $job.Authority
        RequestId = $job.Request.Id
        Template = $job.Template.Id
        Event = $job.Event
        EventId = $job.EventId
        ActionId = $job.ActionId
        AttemptId = $attempt
        Rule = $job.Rule
        Script = $job.Script
    }
}

if ($AttemptId -ne [guid]::Empty)
{
    # Read the dispatcher's captured job after the child joins the Windows job object.
    $fields = [ordered]@{ Component = 'Dispatcher'; AttemptId = $AttemptId }
    $step = 'ReadJob'
    try
    {
        $reader = [IO.StreamReader]::new([Console]::OpenStandardInput(),[Text.Encoding]::UTF8)
        try { $data = $reader.ReadToEnd() | ConvertFrom-Json }
        finally { $reader.Dispose() }
        $fields = Get-ActionFields $data $AttemptId
        $step = 'LoadScript'
        $name = [string]$data.Script
        $null = [Reflection.Assembly]::LoadFrom((Join-Path $PSScriptRoot 'CertTailor.Exit.dll'))
        if (![CertTailor.ExitModule]::IsScriptName($name)) { throw 'Invalid script name.' }
        $script = Get-Item -LiteralPath (Join-Path "$PSScriptRoot\Scripts" $name)
        if ($script.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked scripts are unsupported.' }
        $step = 'InvokeScript'
        $LASTEXITCODE = 0
        & $script.FullName -EventData $data
        if (!$?)
        {
            $fields.ExitCode = if ($LASTEXITCODE) { $LASTEXITCODE } else { 1 }
            Write-OperationEvent $source 203 'PowerShell action returned failure.' $fields Error
            exit $fields.ExitCode
        }
    }
    catch
    {
        $fields.Step = $step
        Write-OperationEvent $source 203 'PowerShell action failed.' $fields Error $_
        exit 1
    }
    exit 0
}

# Task Scheduler permits a single dispatcher. Each action gets its own noninteractive process and timeout.
$batch = [ordered]@{ Component = 'Dispatcher'; BatchId = [guid]::NewGuid(); Step = 'AcquireLock' }
try
{
    try { $lock = [IO.File]::Open((Join-Path $pending '.dispatcher.lock'),'OpenOrCreate','ReadWrite','None') }
    catch [IO.IOException]
    {
        if (($_.Exception.HResult -band 0xffff) -in 32,33)
        {
            Write-OperationEvent $source 234 'Dispatcher lock is already held.' $batch
            return
        }
        throw
    }
    $null = [Reflection.Assembly]::LoadFrom((Join-Path $PSScriptRoot 'CertTailor.Exit.dll'))
    $batch.Step = 'EnumeratePending'
    foreach ($file in Get-ChildItem -LiteralPath $pending -File -Filter '*.json' | Sort-Object Name)
    {
        $batch.Step = 'ProcessJob'
        $batch.Job = $file.Name
        $timer = [Diagnostics.Stopwatch]::StartNew()
        $attempt = [guid]::NewGuid()
        $fields = [ordered]@{ Component = 'Dispatcher'; Job = $file.Name; AttemptId = $attempt }
        $outcome = 'InvalidJob'
        try
        {
            if ($file.Name -cnotmatch $jobPattern) { throw 'Invalid job name.' }
            $json = [IO.File]::ReadAllText($file.FullName)
            $job = $json | ConvertFrom-Json
            $fields = Get-ActionFields $job $attempt
            $seconds = if ($null -eq $job.TimeoutSeconds) { 120 } else { [int]$job.TimeoutSeconds }
            if ($seconds -lt 1 -or $seconds -gt 2147483) { throw 'Invalid script timeout.' }
            $fields.TimeoutSeconds = $seconds
            $outcome = 'StartFailed'
            Write-OperationEvent $source 230 'Starting PowerShell action.' $fields
            $childId = 0
            $code = [CertTailor.ExitModule]::RunAction($json,$attempt,$seconds,[ref]$childId)
            $fields.ProcessId = $childId
            if ($null -eq $code)
            {
                $outcome = 'TimedOut'
                throw "The script exceeded its $seconds second timeout."
            }
            $fields.ExitCode = $code
            $outcome = 'ProcessFailed'
            if ($code -ne 0) { throw "PowerShell exit code $code." }
        }
        catch
        {
            $failure = $_
            $fields.Outcome = $outcome
            $fields.ElapsedMs = $timer.ElapsedMilliseconds
            try
            {
                $target = Join-Path $failed $file.Name
                try { [IO.File]::Move($file.FullName,$target) }
                catch [IO.IOException]
                {
                    if (![IO.File]::Exists($target)) { throw }
                    $retained = '{0:D19}-{1:N}-0000.json' -f [datetime]::UtcNow.Ticks,$attempt
                    [IO.File]::Move($file.FullName,(Join-Path $failed $retained))
                    $fields.RetainedJob = $retained
                }
            }
            catch
            {
                Write-OperationEvent $source 232 'Could not move the job to Queue\Failed.' $fields Error $_
                continue
            }
            Write-OperationEvent $source 202 'Action moved to Queue\Failed.' $fields Error $failure
            continue
        }

        # Only report success after the completed job has been acknowledged on disk.
        $fields.ElapsedMs = $timer.ElapsedMilliseconds
        try { [IO.File]::Delete($file.FullName) }
        catch
        {
            Write-OperationEvent $source 232 'Script succeeded. Could not remove its pending job.' $fields Error $_
            continue
        }
        Write-OperationEvent $source 231 'PowerShell action succeeded and its job was removed.' $fields
    }
}
catch
{
    Write-OperationEvent $source 233 'Dispatcher stopped before completing the batch.' $batch Error $_
    throw
}
finally { if ($lock) { $lock.Dispose() } }
