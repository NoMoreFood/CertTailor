param([Parameter(Mandatory)][string]$Release, [Parameter(Mandatory)][string]$WorkingDirectory)

$ErrorActionPreference = 'Stop'
$result = Join-Path $WorkingDirectory 'EditorResult.json'
try
{
    $checks = foreach ($name in 'EditorWorkflow.ps1','EditorValues.ps1','EditorExit.ps1')
    {
        $test = Join-Path $PSScriptRoot $name
        $errorLog = Join-Path $WorkingDirectory ($name + '.log')
        & powershell.exe -NoProfile -STA -NonInteractive -ExecutionPolicy Bypass `
            -File $test $Release $WorkingDirectory 2> $errorLog
        if ($LASTEXITCODE -ne 0)
        {
            $details = Get-Content -LiteralPath $errorLog -Raw
            throw "$name returned exit code $LASTEXITCODE. $details"
        }
    }
    $outcome = @{ Passed=$true; Checks=@($checks | Where-Object { $_ -like 'PASS *' }) }
}
catch { $outcome = @{ Passed=$false; Error=$_.Exception.Message; Location=$_.ScriptStackTrace } }
[IO.File]::WriteAllText($result, ($outcome | ConvertTo-Json -Depth 3))
if (!$outcome.Passed) { exit 1 }
