$operationActorSid = try
{
    $logIdentity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { $logIdentity.User.Value } finally { $logIdentity.Dispose() }
}
catch { $null }

function Write-OperationEvent(
    [string]$Source, [int]$Id, [string]$Message, [Collections.IDictionary]$Fields,
    [Diagnostics.EventLogEntryType]$Level = 'Information', [Management.Automation.ErrorRecord]$Failure)
{
    # Only caller-selected identifiers and outcomes belong in the log. Script errors can contain request values.
    try
    {
        $lines = [Collections.Generic.List[string]]::new()
        $lines.Add($Message)
        if ($operationActorSid) { $lines.Add("ActorSid=$operationActorSid") }
        foreach ($key in $Fields.Keys)
        {
            if ($null -eq $Fields[$key]) { continue }
            $value = [string]$Fields[$key]
            if ($value.Length -gt 1024) { $value = $value.Substring(0,1024) + '...' }
            $lines.Add("$key=" + ($value -replace '[\p{Cc}\u2028\u2029]',' '))
        }
        if ($Failure)
        {
            $errorCause = $Failure.Exception.GetBaseException()
            $lines.Add('ErrorType=' + $errorCause.GetType().Name)
            $lines.Add('HResult=0x' + $errorCause.HResult.ToString('X8'))
        }
        $entry = $lines -join [Environment]::NewLine
        [Diagnostics.EventLog]::WriteEntry($Source,$entry.Substring(0,[Math]::Min(15000,$entry.Length)),$Level,$Id)
    }
    catch { }
}
