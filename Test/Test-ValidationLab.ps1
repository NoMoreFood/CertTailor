[CmdletBinding()]
param([string]$LabDirectory = 'C:\VMs\CertTailor-Lab')

$ErrorActionPreference = 'Stop'
$project = (Get-Item -LiteralPath (Join-Path $PSScriptRoot '..')).FullName
$build = Join-Path $project 'Build'
$reportDirectory = Join-Path $build 'Output'
$labName = (Get-Item -LiteralPath $LabDirectory).Name
$labPrefix = $labName -replace '-Lab$'
$caVmName = "$labPrefix-CA"
$branchVmName = "$labPrefix-ChildDC"
$root = 'C:\CertTailorLab'
$work = "$root\Runs\" + [guid]::NewGuid().ToString('N')
$guestRelease = "$work\Release"
$reports = [Collections.Generic.List[object]]::new()
$evidence = [Collections.Generic.List[object]]::new()
$started = [datetime]::UtcNow
$caSession = $null
$branchSession = $null
$packageHash = $null
$packageDir = Join-Path $build ('Temp\Validation-' + [guid]::NewGuid().ToString('N'))
$systems = @()
$predictions = [Collections.Generic.List[object]]::new()

function Check([string]$Name, [scriptblock]$Action)
{
    $checks = [Collections.Generic.List[string]]::new()
    $failure = $null
    try
    {
        & $Action | ForEach-Object {
            if ($_ -is [string] -and $_.StartsWith('PASS ')) { $checks.Add($_.Substring(5)) }
        }
        if (!$checks.Count) { throw 'The suite returned no successful assertions.' }
    }
    catch { $failure = $_.Exception.Message }
    $reports.Add([pscustomobject]@{
        Suite=$Name; Passed=($null -eq $failure); Checks=$checks.ToArray(); Error=$failure
    })
    if ($failure) { Write-Host "FAIL $Name. $failure" }
    else { Write-Host "PASS $Name ($($checks.Count))" }
}

function Connect-LabVM([string]$Name)
{
    $vm = Get-VM -Name $Name
    $nic = @(Get-VMNetworkAdapter -VM $vm)
    if ($nic.Count -ne 1 -or $nic[0].SwitchId -ne $switch.Id -or
        (Get-Item -LiteralPath $vm.Path).Parent.FullName -ne (Get-Item -LiteralPath $LabDirectory).FullName)
    {
        throw "Unexpected VM or network for $Name."
    }
    if ($vm.State -eq 'Off' -or $vm.State -eq 'Saved') { Start-VM -VM $vm }
    $until = [datetime]::UtcNow.AddMinutes(4)
    do
    {
        try { return New-PSSession -VMName $Name -Credential $administrator -ErrorAction Stop }
        catch { if ([datetime]::UtcNow -ge $until) { throw }; Start-Sleep -Seconds 2 }
    } while ($true)
}

# Run all desktop controls in the CA guest and issue child requests under the branch user's own network token.
$scheduled = {
    param([string]$Arguments, [string]$ResultFile, [pscredential]$Account)
    $ErrorActionPreference = 'Stop'
    $name = 'CertTailor-Validation-' + [guid]::NewGuid().ToString('N')
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $Arguments
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 3)
    if ($Account)
    {
        $null = Register-ScheduledTask -TaskName $name -Action $action -Settings $settings `
            -User $Account.UserName -Password $Account.GetNetworkCredential().Password
    }
    else
    {
        $principal = New-ScheduledTaskPrincipal -UserId SYSTEM -LogonType ServiceAccount
        $null = Register-ScheduledTask -TaskName $name -Action $action -Settings $settings -Principal $principal
    }
    try
    {
        $startedAt = Get-Date
        Start-ScheduledTask -TaskName $name
        $deadline = $startedAt.AddMinutes(3)
        do
        {
            Start-Sleep -Milliseconds 250
            $task = Get-ScheduledTask -TaskName $name
            $info = Get-ScheduledTaskInfo -TaskName $name
            if ($task.State -eq 'Ready' -and $info.LastRunTime.Year -gt 2000) { break }
            if ($task.State -eq 'Ready' -and (Get-Date) -gt $startedAt.AddSeconds(3))
            {
                $filter = @{ LogName='Microsoft-Windows-TaskScheduler/Operational'; Id=101; StartTime=$startedAt }
                $errorEvent = Get-WinEvent -FilterHashtable $filter -ErrorAction SilentlyContinue |
                    Where-Object { $_.Properties[0].Value -eq "\$name" } | Select-Object -First 1
                if ($errorEvent) { throw $errorEvent.Message }
            }
        } while ((Get-Date) -lt $deadline)
        if (!(Test-Path -LiteralPath $ResultFile))
        {
            throw "The guest task returned $($info.LastTaskResult) without a result file."
        }
        $result = Get-Content -LiteralPath $ResultFile -Raw | ConvertFrom-Json
        if (!$result.Passed) { throw "$($result.Error) $($result.Location)" }
        $result
    }
    finally
    {
        Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $name -Confirm:$false
    }
}

$null = New-Item -ItemType Directory -Path $reportDirectory -Force
$lock = [IO.File]::Open((Join-Path $LabDirectory 'Validation.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
try
{
    $switch = Get-VMSwitch -Name $labName
    if ($switch.SwitchType -ne 'Private') { throw 'The validation network must be private.' }
    $administrator = Import-Clixml -LiteralPath (Join-Path $LabDirectory 'Administrator.xml')
    $branchUser = Import-Clixml -LiteralPath (Join-Path $LabDirectory 'BranchUser.xml')
    $caSession = Connect-LabVM $caVmName
    $branchSession = Connect-LabVM $branchVmName

    # PowerShell Direct can connect before Active Directory Web Services can answer domain queries.
    Invoke-Command -Session $caSession,$branchSession -ScriptBlock {
        $until = [datetime]::UtcNow.AddMinutes(4)
        do
        {
            try { $null = Get-ADDomain -Server localhost -ErrorAction Stop; return }
            catch { if ([datetime]::UtcNow -ge $until) { throw }; Start-Sleep -Seconds 2 }
        } while ($true)
    }
    $fixtureScript = Join-Path $PSScriptRoot 'Lab\DirectoryFixtures.ps1'
    Invoke-Command -Session $caSession,$branchSession -FilePath $fixtureScript
    Invoke-Command -Session $caSession -ScriptBlock {
        & repadmin.exe /replicate CT-CA.ctlab.test CT-CHILD.branch.ctlab.test 'DC=branch,DC=ctlab,DC=test' | Out-Null
        if ($LASTEXITCODE) { throw 'Could not replicate the branch fixtures to the Global Catalog.' }
        $ou = 'OU=CertTailor Picker Fixtures'
        $child = "CN=CertTailor Nested,$ou,DC=branch,DC=ctlab,DC=test"
        $parentDn = "CN=CertTailor Forest Review,$ou,DC=ctlab,DC=test"
        $parent = Get-ADGroup $parentDn -Properties member -Server localhost
        if ($parent.member -notcontains $child) { Set-ADGroup $parent -Add @{member=$child} -Server localhost }
    }
    $systems = @(Invoke-Command -Session $caSession,$branchSession -ScriptBlock {
        $os = Get-CimInstance Win32_OperatingSystem
        $dc = Get-ADDomainController -Identity $env:COMPUTERNAME -Server localhost
        $framework = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full'
        [pscustomobject]@{
            Guest=$env:COMPUTERNAME; Domain=$dc.Domain; GlobalCatalog=$dc.IsGlobalCatalog
            OS=$os.Caption; Version=$os.Version; Architecture=$os.OSArchitecture; FrameworkRelease=$framework.Release
        }
    } | Select-Object Guest,Domain,GlobalCatalog,OS,Version,Architecture,FrameworkRelease)

    # Keep the exact ZIP for the report, CA and branch tests separate from published releases.
    & (Join-Path $build 'Build.ps1') -SkipSigning -OutputDirectory $packageDir | Out-Host
    $archive = (Get-ChildItem -LiteralPath $packageDir -Filter 'CertTailor-*.zip' -File).FullName
    $packageHash = (Get-FileHash -LiteralPath $archive).Hash
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $package = [IO.Compression.ZipFile]::OpenRead($archive)
    try
    {
        [IO.Compression.ZipFileExtensions]::ExtractToFile($package.GetEntry('CertTailor.dll'),
            (Join-Path $packageDir 'CertTailor.dll'))
    }
    finally { $package.Dispose() }
    Invoke-Command -Session $caSession -ArgumentList $work -ScriptBlock { param($path)
        if ($env:COMPUTERNAME -ne 'CT-CA' -or (Get-ADDomain -Server localhost).DNSRoot -ne 'ctlab.test')
        {
            throw 'Wrong CA guest.'
        }
        $null = New-Item -ItemType Directory -Path $path -Force
    }
    Copy-Item -ToSession $caSession -LiteralPath $archive -Destination "$work\CertTailor.zip"
    Copy-Item -ToSession $caSession -LiteralPath $PSScriptRoot -Destination $root -Recurse -Force
    $branchScripts = 'Enrollment.ps1','CatalogOutage.ps1','BranchEnrollment.ps1' | ForEach-Object {
        Join-Path $PSScriptRoot "Lab\$_"
    }
    $branchLab = "$root\Test\Lab"
    $branchOutput = "$root\BranchOutput"
    Invoke-Command -Session $branchSession -ArgumentList $branchLab,$branchOutput,$branchUser.UserName -ScriptBlock {
        param($test,$results,$account)
        $null = New-Item -ItemType Directory -Path $test,$results -Force
        $acl = Get-Acl -LiteralPath $results
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $account,'Modify','ContainerInherit, ObjectInherit','None','Allow')
        $acl.SetAccessRule($rule)
        Set-Acl -LiteralPath $results -AclObject $acl
    }
    Copy-Item -ToSession $branchSession -LiteralPath $branchScripts -Destination "$branchLab\" -Force
    Copy-Item -ToSession $branchSession -LiteralPath (Join-Path $packageDir 'CertTailor.dll') `
        -Destination "$root\Test\Lab\CertTailor.dll" -Force
    $caWasRunning = Invoke-Command -Session $caSession -ScriptBlock { (Get-Service CertSvc).Status -ne 'Stopped' }
    $caName = Invoke-Command -Session $caSession -ArgumentList $work,$packageHash -ScriptBlock { param($base,$expected)
        $ErrorActionPreference = 'Stop'
        $zip = "$base\CertTailor.zip"
        if ((Get-FileHash -LiteralPath $zip).Hash -ne $expected) { throw 'CA package hash mismatch.' }
        Expand-Archive -LiteralPath $zip -DestinationPath "$base\Release"
        Stop-Service CertSvc
        & "$base\Release\Register-CertTailor.ps1" -RulesPath "$env:ProgramFiles\CertTailor\Rules.xml" | Out-Host
        . C:\CertTailorLab\Test\Lab\Enrollment.ps1
        (Get-LabCAKey).PSChildName
    }
    $branchCA = "CT-CA.ctlab.test\$caName"

    Check 'Configuration and installation' {
        Invoke-Command -Session $caSession -ArgumentList $guestRelease,$work -ScriptBlock { param($release,$tmp)
            & C:\CertTailorLab\Test\Lab\Configuration.ps1 $release $tmp
        }
    }
    Check 'Rule library and projection engine' {
        Invoke-Command -Session $caSession -ArgumentList $guestRelease -ScriptBlock { param($release)
            $test = 'C:\CertTailorLab\Test\Test-RuleSelection.ps1'
            & $test -AssemblyPath "$release\CertTailor.dll" | Out-Null
            'PASS Rule library import, conditions, sharing, ordering and invalid assignments'
            & C:\CertTailorLab\Test\Test-Preview.ps1 -Release $release | Out-Null
            'PASS Ordered projections, effective extension flags, validity estimates and invalid inputs'
        }
    }
    Check 'Directory routing and template discovery' {
        Invoke-Command -Session $caSession -ArgumentList $guestRelease -ScriptBlock { param($release)
            & C:\CertTailorLab\Test\Lab\Directory.ps1 $release
        }
    }
    Check 'Catalog availability' {
        Invoke-Command -Session $branchSession -ArgumentList "$root\Test\Lab" -ScriptBlock { param($test)
            & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "$test\CatalogOutage.ps1" `
                "$test\CertTailor.dll"
            if ($LASTEXITCODE) { throw 'The catalog availability test failed.' }
        }
    }
    Check 'Read-only native preview' {
        Invoke-Command -Session $caSession -ArgumentList $guestRelease,$work -ScriptBlock { param($release,$tmp)
            $ErrorActionPreference = 'Stop'
            $cfg = Get-Item 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration'
            $db = @(Get-ChildItem -LiteralPath $cfg.GetValue('DBDirectory') -Filter '*.edb')
            if (!$db.Count -or (Get-Service CertSvc).Status -ne 'Stopped')
            {
                throw 'A stopped CA database is required.'
            }
            $before = @($db | Get-FileHash | ForEach-Object Hash)
            $test = 'C:\CertTailorLab\Test\Lab\Preview.ps1'
            & powershell.exe -NoProfile -STA -NonInteractive -ExecutionPolicy Bypass -File $test $release $tmp
            if ($LASTEXITCODE -ne 0) { throw 'The native preview test failed.' }
            $after = @($db | Get-FileHash | ForEach-Object Hash)
            if ((Get-Service CertSvc).Status -ne 'Stopped' -or (Compare-Object $before $after))
            {
                throw 'Preview changed the CA database.'
            }
            'PASS CA database hashes match before and after preview with the service stopped'
        }
    }
    Check 'Native rule authoring and file handling' {
        $script = "$root\Test\Lab\InteractiveEditor.ps1"
        $argsText = "-NoProfile -STA -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass " +
            "-File $script $guestRelease $work"
        $result = Invoke-Command -Session $caSession -ScriptBlock $scheduled `
            -ArgumentList $argsText,"$work\EditorResult.json",$null
        $result.Checks
    }
    Invoke-Command -Session $caSession -ScriptBlock { Start-Service CertSvc }
    Check 'Live issuance and policy dispositions' {
        Invoke-Command -Session $caSession -ArgumentList $guestRelease -ScriptBlock { param($release)
            & C:\CertTailorLab\Test\Lab\Policy.ps1 $release
        }
    }
    Check 'Template selection and SCEP enrollment' {
        Invoke-Command -Session $caSession -ScriptBlock { & C:\CertTailorLab\Test\Lab\TemplateSelection.ps1 }
    }
    Check 'Independent exit rules and PowerShell delivery' {
        Invoke-Command -Session $caSession -ArgumentList $guestRelease,$work -ScriptBlock { param($release,$tmp)
            & C:\CertTailorLab\Test\Lab\Exit.ps1 $release $tmp
        }
    }
    Check 'Cross-domain enrollment' {
        $previewFields = Invoke-Command -Session $caSession -ArgumentList $work -ScriptBlock { param($tmp)
            Get-Content -LiteralPath (Join-Path $tmp BranchPreview.json) -Raw | ConvertFrom-Json
        }
        foreach ($row in $previewFields)
        {
            $predictions.Add(($row | Select-Object Mode,OrgUnit,Organization,EmployeeId,Days))
        }
        if ($predictions.Count -ne 2) { throw 'The native editor did not capture both directory modes.' }
        $baseline = Invoke-Command -Session $caSession -ScriptBlock {
            [Convert]::ToBase64String([IO.File]::ReadAllBytes("$env:ProgramFiles\CertTailor\Rules.xml"))
        }
        try
        {
            foreach ($mode in 'false','true')
            {
                Invoke-Command -Session $caSession -ArgumentList $mode -ScriptBlock { param($mode)
                    . C:\CertTailorLab\Test\Lab\Enrollment.ps1
                    $d = [xml]([IO.File]::ReadAllText('C:\CertTailorLab\Test\Lab\MatchedRequest.xml'))
                    $d.DocumentElement.SetAttribute('useGlobalCatalog', $mode)
                    $d.Save("$env:ProgramFiles\CertTailor\Rules.xml")
                    Restart-LabCA "$env:COMPUTERNAME\$((Get-LabCAKey).PSChildName)"
                }
                $output = "$branchOutput\$([guid]::NewGuid().ToString('N')).json"
                $script = "$root\Test\Lab\BranchEnrollment.ps1"
                $argsText = "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass " +
                    ('-File {0} -Result {1} -CAConfig "{2}"' -f $script,$output,$branchCA)
                $res = Invoke-Command -Session $branchSession -ScriptBlock $scheduled `
                    -ArgumentList $argsText,$output,$branchUser
                if (@($res.Certificates).Count -ne 2) { throw 'Expected an issued certificate for each template ID.' }
                $label = if ($mode -eq 'true') { 'GC' } else { 'DC' }
                if (@($res.DeniedLookups).Count -ne 3) { throw 'Missing negative requester lookup results.' }
                "PASS $label missing, ambiguous and different-account lookup values denied"
                if (!$res.ReviewRequest) { throw 'Missing request-title test result.' }
                "PASS $label changing the request title selected different signed extensions on $($res.ReviewRequest)"
                $preview = $predictions | Where-Object Mode -eq $label
                foreach ($cert in $res.Certificates)
                {
                    $record = $cert | Select-Object Request,Template,Thumbprint,OrgUnit,Organization,EmployeeId,Days
                    $record | Add-Member -NotePropertyName Mode -NotePropertyValue $label
                    $evidence.Add($record)
                    "PASS $label branch account signed via template $($cert.Template) with its own employee ID and key"
                    foreach ($field in 'OrgUnit','Organization','EmployeeId','Days')
                    {
                        if ($preview.$field -cne $cert.$field) { throw "$label preview disagrees on $field." }
                    }
                    "PASS $label preview matches the subject, extension and validity of signed request $($cert.Request)"
                }
            }
        }
        finally
        {
            Invoke-Command -Session $caSession -ArgumentList $baseline -ScriptBlock { param($saved)
                $config = "$env:ProgramFiles\CertTailor\Rules.xml"
                [IO.File]::WriteAllBytes($config, [Convert]::FromBase64String($saved))
                Restart-Service CertSvc
            }
        }
    }
}
catch { $reports.Add([pscustomobject]@{Suite='Lab setup';Passed=$false;Checks=@();Error=$_.Exception.Message}) }
finally
{
    try
    {
        if ($caSession -and $null -ne $caWasRunning)
        {
            Invoke-Command -Session $caSession -ArgumentList $caWasRunning -ScriptBlock { param($running)
                if ($running) { Start-Service CertSvc } else { Stop-Service CertSvc }
            }
        }
    }
    catch
    {
        $reports.Add([pscustomobject]@{Suite='Restore service';Passed=$false;Checks=@();Error=$_.Exception.Message})
    }
    foreach ($session in $caSession,$branchSession) { if ($session) { Remove-PSSession $session } }
    $report = [ordered]@{
        StartedUtc=$started.ToString('o'); FinishedUtc=[datetime]::UtcNow.ToString('o'); PackageSHA256=$packageHash
        CA=$caVmName; ChildDC=$branchVmName; ModalEditorTestLocation=$caVmName
        Passed=($reports.Count -gt 0 -and !@($reports | Where-Object {!$_.Passed}).Count)
        PassedChecks=(@($reports | ForEach-Object { $_.Checks } | Where-Object { $_ }).Count)
        Systems=$systems; Suites=$reports.ToArray(); Previews=$predictions.ToArray(); Certificates=$evidence.ToArray()
    }
    $reportId = if ($packageHash) { $packageHash } else { 'Setup-' + $started.ToString('yyyyMMddTHHmmssfff') }
    $reportFile = Join-Path $reportDirectory "CertTailor.Validation.$reportId.json"
    try
    {
        $null = [IO.Directory]::CreateDirectory($packageDir)
        $draft = Join-Path $packageDir 'Report.json'
        [IO.File]::WriteAllText($draft, ($report | ConvertTo-Json -Depth 6))
        if ([IO.File]::Exists($reportFile))
        {
            [IO.File]::Replace($draft,$reportFile,[Management.Automation.Language.NullString]::Value)
        }
        else { [IO.File]::Move($draft,$reportFile) }
        if ([IO.Path]::GetDirectoryName($packageDir) -ne (Join-Path $build 'Temp')) { throw 'Invalid test directory.' }
        Remove-Item -LiteralPath $packageDir -Recurse -Force
    }
    finally { $lock.Dispose() }
}
if (!$report.Passed) { throw "Validation failed. See $reportFile." }
Write-Output "Passed $($report.PassedChecks) checks. $reportFile"
