param([Parameter(Mandatory)][string]$Release, [Parameter(Mandatory)][string]$WorkingDirectory)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot Enrollment.ps1)
if ($env:COMPUTERNAME -ne 'CT-CA' -or (Get-ADDomain -Server localhost).DNSRoot -ne 'ctlab.test')
{
    throw 'Exit integration requires the dedicated validation CA.'
}
$domain = Get-ADDomain -Server localhost
$group = (Get-ADGroup -Identity ($domain.DomainSID.Value + '-512') -Server localhost).DistinguishedName
$schema = (Get-ADRootDSE -Server localhost).configurationNamingContext
$filter = '(&(objectClass=pKICertificateTemplate)(cn=User))'
$template = Get-ADObject -Server localhost -SearchBase $schema -LDAPFilter $filter -Properties msPKI-Cert-Template-OID
$templateOid = $template.'msPKI-Cert-Template-OID'
$caSettings = Get-LabCAKey
$ca = "$env:COMPUTERNAME\$($caSettings.PSChildName)"
$reg = $caSettings.PSPath
$policy = (Get-Item "$reg\PolicyModules").GetValue('Active')
$prior = @((Get-Item "$reg\ExitModules").GetValue('Active'))
$disposition = (Get-Item "$reg\PolicyModules\$policy").GetValue('RequestDisposition')
$install = "$env:ProgramFiles\CertTailor\Exit"
$rules = "$install\ExitRules.xml"
$original = if (Test-Path -LiteralPath $rules) { [Convert]::ToBase64String([IO.File]::ReadAllBytes($rules)) }
$fixture = Join-Path $WorkingDirectory 'ExitFixture'
$null = [IO.Directory]::CreateDirectory("$fixture\Scripts")
$tag = [guid]::NewGuid().ToString('N')
$capture = "Capture $([char]0x00e9)-$tag.ps1"
$fail = "Fail-$tag.ps1"
$slow = "Wait-$tag.ps1"
$started = Get-Date
$registration = Join-Path $Release Register-CertTailorExit.ps1
$admin = $null
$client = $null
function Captures
{
    @(Get-WinEvent -FilterHashtable @{LogName='Application';ProviderName='CertTailorExit';Id=211;
        StartTime=$started} -ErrorAction SilentlyContinue |
        ForEach-Object { $_.Properties[0].Value | ConvertFrom-Json } |
        Where-Object { $_.Tag -eq $tag })
}
function Wait-Exit([scriptblock]$Until)
{
    $deadline = [datetime]::UtcNow.AddSeconds(100)
    do
    {
        if (& $Until) { return }
        Start-Sleep -Milliseconds 350
    } while ([datetime]::UtcNow -lt $deadline)
    $errors = Get-WinEvent -FilterHashtable @{LogName='Application';ProviderName='CertTailorExit';
        StartTime=$started} -MaxEvents 5 -ErrorAction SilentlyContinue
    throw "Exit action timed out. $($errors.Message -join ' ')"
}

# Record the script argument and worker identity from the actual scheduled action.
$code = @'
param($EventData)
$cert = $EventData.Certificate
$data = [ordered]@{
    Tag = ([IO.Path]::GetFileNameWithoutExtension($PSCommandPath) -split '-')[1]
    Event = $EventData.Event; Rule = $EventData.Rule; EventId = $EventData.EventId; ActionId = $EventData.ActionId
    Id = $EventData.Request.Id; Requester = $EventData.Request.Requester; Authority = $EventData.Authority
    Subject = $EventData.Request.Properties.'Subject.CommonName'; Template = $EventData.Template.Id
    AttrTemplate = $EventData.Request.Attributes.CertificateTemplate
    Submitted = $EventData.Request.Properties.SubmittedWhen
    State = $EventData.Request.Disposition; Reason = $EventData.Revocation.Reason
    Effective = $EventData.Revocation.EffectiveUtc
    Groups = $EventData.User.MatchedGroups
    Sid = $EventData.User.Sid; TemplateCN = @($EventData.Template.Attributes.cn)[0].Text
    Worker = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value; Thumbprint = $cert.Thumbprint
    Der = $cert.DerBase64; HasExtensions = @($cert.Extensions | Where-Object { $_.Oid }).Count -gt 0
}
Write-EventLog -LogName Application -Source CertTailorExit -EntryType Information -EventId 211 -Message (
    $data | ConvertTo-Json -Compress)
'@
[IO.File]::WriteAllText("$fixture\Scripts\$capture",$code)
$marker = Join-Path "$install\Scripts" "$tag.ready"
$failureScript = @'
param($EventData)
$base = [IO.Path]::GetFileNameWithoutExtension($PSCommandPath).Substring(5)
if (![IO.File]::Exists((Join-Path $PSScriptRoot "$base.ready")))
{
    throw "Test action failure: $($EventData.Request.Properties.'Subject.CommonName')"
}
if ([IO.File]::ReadAllText((Join-Path $PSScriptRoot "$base.ready")) -eq 'exit') { exit 7 }
Write-EventLog -LogName Application -Source CertTailorExit -EntryType Information -EventId 212 -Message (
    $EventData.ActionId)
'@
[IO.File]::WriteAllText("$fixture\Scripts\$fail",$failureScript)
[IO.File]::WriteAllText("$fixture\Scripts\$slow",'param($EventData); Start-Sleep -Seconds 90')
$xml = @"
<ExitRules userAttributes="sAMAccountName" templateAttributes="cn">
  <Rule name="Lifecycle" events="Issued Pending Denied Revoked Retrieved Imported" script="$capture">
    <When attribute="sAMAccountName" equals="Administrator"/><When templateAttribute="cn" equals="User"/>
    <When attribute="memberOf" inChain="$group"/>
  </Rule>
  <Rule name="Failure" events="Issued" script="$fail">
    <When requestProperty="Subject.CommonName" equals="Exit-$tag"/>
  </Rule>
  <Rule name="Timeout" events="Issued" timeoutSeconds="2" script="$slow">
    <When requestProperty="Subject.CommonName" equals="Exit-$tag"/>
  </Rule>
  <Rule name="Second Match" events="Issued" script="$capture" match="any">
    <When requestProperty="Subject.CommonName" equals="Exit-$tag"/><When attribute="cn" equals="never"/>
  </Rule>
  <Rule name="Import" events="Imported" script="$capture"/>
  <Template id="$templateOid">
    <Apply rule="Import"/><Apply rule="Failure"/><Apply rule="Timeout"/>
    <Apply rule="Lifecycle"/><Apply rule="Second Match"/>
  </Template>
</ExitRules>
"@
[IO.File]::WriteAllText("$fixture\Rules.xml",$xml)
try
{
    Stop-Service CertSvc
    & powershell.exe -NoProfile -NonInteractive -File $registration -RulesPath "$fixture\Rules.xml" `
        -ScriptsPath "$fixture\Scripts"
    if ($LASTEXITCODE) { throw 'Could not register exit fixture.' }
    $exits = (Get-Item "$reg\ExitModules").GetValue('Active')
    $expected = @($prior | Where-Object { $_ -ne 'CertTailor.Exit' }) + 'CertTailor.Exit'
    Assert-Lab ($policy -ceq (Get-Item "$reg\PolicyModules").GetValue('Active') -and
        !(Compare-Object $expected $exits)) 'Exit coexists with policy and other exits'
    $held = [IO.File]::Open("$install\CertTailor.Editor.exe",'Open','Read','Read')
    try { & $registration -RulesPath "$fixture\Rules.xml" -ScriptsPath "$fixture\Scripts"; $blocked = $false }
    catch { $blocked = $_.Exception.Message -like 'Close the programs using*' }
    finally { $held.Dispose() }
    $stages = @(Get-ChildItem -LiteralPath $install -Directory | Where-Object Name -match '^[0-9a-f]{32}$')
    $taskName = 'CertTailor Exit Actions'
    $dispatcher = Get-ScheduledTask -TaskPath '\' -TaskName $taskName
    Assert-Lab ($blocked -and !$stages.Count -and $dispatcher.Settings.Enabled) `
        'Registration refuses files in use and restores dispatcher scheduling'

    $type = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes("$install\CertTailor.Exit.dll")).GetType(
        'CertTailor.ExitModule')
    # Force publication to fail after a real account switch and compare the original task and queue ACLs.
    $scheduler = New-Object -ComObject Schedule.Service
    $scheduler.Connect()
    $rootFolder = $scheduler.GetFolder('\')
    $otherFolder = $rootFolder.CreateFolder("CertTailor-Validation-$tag")
    try
    {
        $rootTask = $rootFolder.GetTask($taskName)
        $definition = $scheduler.NewTask(0)
        $definition.Actions.Create(0).Path = "$env:SystemRoot\System32\whoami.exe"
        $other = $otherFolder.RegisterTaskDefinition($taskName,$definition,2,'S-1-5-19',$null,5)
        $held = [IO.FileStream]::new("$rules.CertTailor.lock",[IO.FileMode]::CreateNew,
            [IO.FileAccess]::Write,[IO.FileShare]::None,1,[IO.FileOptions]::DeleteOnClose)
        try
        {
            $blocked = $false
            try { & $registration -Disable | Out-Null }
            catch { $blocked = $true }
            Assert-Lab ($blocked -and $rootTask.Enabled -and
                (Get-Item "$reg\ExitModules").GetValue('Active') -contains 'CertTailor.Exit') `
                'Disable preserves activation while another configuration writer holds the lock'
        }
        finally { $held.Dispose() }
        & $registration -Disable | Out-Null
        $remaining = @((Get-Item "$reg\ExitModules").GetValue('Active') | Where-Object { $_ })
        Assert-Lab (!$rootTask.Enabled -and $other.Enabled -and
            ($remaining -join '|') -ceq (@($exits -ne 'CertTailor.Exit') -join '|')) `
            'Disable affects only the root dispatcher and its own CA registration'
    }
    finally
    {
        if ($rootTask) { $rootTask.Enabled = $true }
        Set-ItemProperty "$reg\ExitModules" Active ([string[]]$exits)
        if ($other) { $otherFolder.DeleteTask($taskName,0) }
        $rootFolder.DeleteFolder($otherFolder.Name,0)
    }
    $dirs = @("$install\Queue","$install\Queue\Pending","$install\Queue\Failed")
    $lock = [IO.File]::Open("$install\Queue\Pending\.dispatcher.lock",'OpenOrCreate','ReadWrite','None')
    try
    {
        $beforeAcl = @($dirs | ForEach-Object { (Get-Acl -LiteralPath $_).Sddl })
        $beforeTask = Export-ScheduledTask -TaskName $taskName
        $scheduler = New-Object -ComObject Schedule.Service
        $scheduler.Connect()
        $folder = $scheduler.GetFolder('\')
        $security = $folder.GetTask($taskName).GetSecurityDescriptor(7)
        $flags = [Reflection.BindingFlags]'NonPublic,Static'
        $settings = $type.Assembly.GetType('CertTailor.ExitActions').GetMethod('ApplyAccount',$flags)
        $failure = $null
        $arguments = [object[]]::new(4)
        $arguments[0] = $install.ToString()
        $arguments[1] = 'CTLAB\CTExitWorker$'
        $arguments[3] = [Action]{ throw 'Fixture publish failure.' }
        try { $settings.Invoke($null,$arguments) }
        catch { $failure = $_.Exception.GetBaseException().Message }
        if ($failure -ne 'Fixture publish failure.') { throw "Unexpected account change result. $failure" }
        $afterTask = Export-ScheduledTask -TaskName $taskName
        if ($beforeTask -cne $afterTask)
        {
            $delta = Compare-Object ($beforeTask -split '\r?\n') ($afterTask -split '\r?\n')
            throw "Task definition changed during rollback. $($delta.InputObject -join ' ')"
        }
        if ($security -cne $folder.GetTask($taskName).GetSecurityDescriptor(7))
        {
            throw 'Task permissions changed during rollback.'
        }
        foreach ($i in 0..2)
        {
            if ($beforeAcl[$i] -cne (Get-Acl -LiteralPath $dirs[$i]).Sddl)
            {
                throw "Queue permissions changed during rollback for $($dirs[$i])."
            }
        }
    }
    finally { $lock.Dispose() }
    Assert-Lab $true 'A failed account change restores task settings and queue permissions'
    $editorTest = Join-Path $PSScriptRoot 'EditorExit.ps1'
    & powershell.exe -NoProfile -STA -NonInteractive -File $editorTest $Release $WorkingDirectory -Installed
    if ($LASTEXITCODE) { throw 'Installed exit editor save checks failed.' }

    foreach ($bad in $xml.Replace($capture,'..\Elsewhere.ps1'),$xml.Replace($capture,'Missing.ps1'),
        $xml.Replace($capture,'NUL.ps1'),$xml.Replace('Issued Pending','Issued Unknown'),
        $xml.Replace('requestProperty="Subject.CommonName"','requestProperty="Unknown"'),'<CertificateRules/>')
    {
        [IO.File]::WriteAllText("$fixture\Bad.xml",$bad)
        $rejected = $false
        try { $type::ValidateRules("$fixture\Bad.xml","$install\Scripts") } catch { $rejected = $true }
        if (!$rejected) { throw 'Invalid exit rules were accepted.' }
    }
    Assert-Lab $true 'Exit validation rejects missing scripts, path traversal, unknown events and invalid criteria'
    [IO.File]::WriteAllText($rules,'<ExitRules><Rule name="Unconfigured"/></ExitRules>')
    Restart-LabCA $ca
    $errorRecord = Get-WinEvent -FilterHashtable @{LogName='Application';ProviderName='CertTailorExit';
        Id=201;StartTime=$started} -MaxEvents 1
    Assert-Lab ($errorRecord.Message -like '*suspended*' -and (Get-Service CertSvc).Status -eq 'Running') `
        'Invalid exit configuration logs an error and the CA continues serving requests'
    [IO.File]::Copy("$fixture\Rules.xml",$rules,$true)
    Set-ItemProperty "$reg\PolicyModules\$policy" RequestDisposition 1
    Restart-LabCA $ca
    $admin = New-Object -ComObject CertificateAuthority.Admin
    $issued = Request-LabCertificate User "CN=Exit-$tag"
    $unassigned = Request-LabCertificate EFS
    $ordinary = Request-LabCertificate User 'CN=Ordinary Exit Test'
    Assert-Lab ($issued.Disposition -eq 3 -and $ordinary.Disposition -eq 3 -and $unassigned.Disposition -eq 3) `
        'Normal enrollment succeeds with a failing exit script'
    Wait-Exit { @(Captures | Where-Object { $_.Id -eq $issued.Id -and $_.Event -eq 'Issued' }).Count -eq 2 }
    $rows = @(Captures | Where-Object { $_.Id -eq $issued.Id -and $_.Event -eq 'Issued' })
    $row = $rows | Where-Object Rule -eq 'Lifecycle'
    Assert-Lab ($row.Worker -ceq 'S-1-5-19' -and $row.Sid -eq (Get-ADUser Administrator).Sid.Value -and
        $row.TemplateCN -eq 'User' -and $row.AttrTemplate -eq 'User' -and $row.Subject -eq "Exit-$tag" -and
        $row.Submitted -match 'Z$' -and $row.Authority -and $row.State -and
        $row.Der -ceq [Convert]::ToBase64String($issued.Certificate.RawData) -and
        $row.Thumbprint -ceq $issued.Certificate.Thumbprint -and $row.HasExtensions) `
        'Local Service received original request, AD metadata, signed bytes, thumbprint and extensions'
    Assert-Lab ($row.Template -eq 'User' -and $row.Groups -contains $group) 'Template OID and group match'
    Assert-Lab (@($rows.EventId | Select-Object -Unique).Count -eq 1 -and
        @($rows.ActionId | Select-Object -Unique).Count -eq 2) 'Shared event ID and distinct action IDs'
    Wait-Exit { @(Captures | Where-Object { $_.Id -eq $ordinary.Id }).Count -ge 1 }
    Assert-Lab (!@(Captures | Where-Object { $_.Id -eq $unassigned.Id -or
        ($_.Id -eq $ordinary.Id -and $_.Rule -ne 'Lifecycle') }).Count) 'Unassigned and unmatched rules skipped'
    $retained = @(Get-ChildItem "$install\Queue\Failed" -Filter '*.json' | Where-Object {
        $job = [IO.File]::ReadAllText($_.FullName) | ConvertFrom-Json
        $job.Script -eq $fail -and $job.Request.Id -eq $issued.Id
    })
    Assert-Lab ($retained.Count -eq 1) 'Failed job retained while subsequent matching scripts completed'
    $timedOut = @(Get-ChildItem "$install\Queue\Failed" -Filter '*.json' | Where-Object {
        $data = [IO.File]::ReadAllText($_.FullName) | ConvertFrom-Json
        $data.Script -eq $slow -and $data.Request.Id -eq $issued.Id -and $data.TimeoutSeconds -eq 2
    })
    Assert-Lab ($timedOut.Count -eq 1) 'A sleeping script times out and the dispatcher continues with the next rule'
    [IO.File]::Move($timedOut[0].FullName,(Join-Path $fixture $timedOut[0].Name))
    $job = [IO.File]::ReadAllText($retained[0].FullName) | ConvertFrom-Json
    [IO.File]::Copy($retained[0].FullName,(Join-Path $fixture $retained[0].Name))
    # Replay while the original failed file still exists. The dispatcher must retain both attempts.
    [IO.File]::WriteAllText($marker,'exit')
    [IO.File]::Copy($retained[0].FullName,(Join-Path "$install\Queue\Pending" $retained[0].Name))
    Start-ScheduledTask -TaskName 'CertTailor Exit Actions'
    Wait-Exit { Get-LabOperation CertTailorExit 202 $started | Where-Object {
        $_.ActionId -eq $job.ActionId -and $_.ExitCode -eq '7'
    } }
    $copies = @(Get-ChildItem "$install\Queue\Failed" -Filter '*.json' | Where-Object {
        ([IO.File]::ReadAllText($_.FullName) | ConvertFrom-Json).ActionId -eq $job.ActionId
    })
    Assert-Lab ($copies.Count -eq 2 -and (Test-Path -LiteralPath $retained[0].FullName)) `
        'A nonzero script exit retains both attempts when the failed filename already exists'
    foreach ($copy in $copies) { if ($copy.Name -ne $retained[0].Name) { [IO.File]::Delete($copy.FullName) } }
    [IO.File]::WriteAllText($marker,'')
    [IO.File]::Move($retained[0].FullName,(Join-Path "$install\Queue\Pending" $retained[0].Name))
    Wait-Exit {
        Get-WinEvent -FilterHashtable @{LogName='Application';ProviderName='CertTailorExit';Id=212;
            StartTime=$started} -ErrorAction SilentlyContinue |
            Where-Object { $_.Properties[0].Value -ceq $job.ActionId }
    }
    Assert-Lab $true 'Scheduled recovery replays a retained job using the same action ID'
    Wait-Exit { Get-LabOperation CertTailorExit 231 $started | Where-Object ActionId -eq $job.ActionId }
    $audit = @(Get-LabOperation CertTailorExit (200,201,202,203,221,222,223,224,225,228,230,231) $started |
        Where-Object RequestId -eq $issued.Id)
    $action = @($audit | Where-Object ActionId -eq $row.ActionId)
    $retry = @($audit | Where-Object ActionId -eq $job.ActionId)
    $completion = $action | Where-Object Code -eq 231
    $policyResult = Get-LabOperation CertTailor 103 $started | Where-Object RequestId -eq $issued.Id
    Assert-Lab ($policyResult.Authority -eq $completion.Authority -and $policyResult.Outcome -eq 'Approved' -and
        $action.Code -contains 225 -and $action.Code -contains 230 -and $completion.ExitCode -eq '0' -and
        $completion.ElapsedMs -match '^\d+$' -and @($action.EventId | Select-Object -Unique).Count -eq 1 -and
        $completion.EventId -eq $row.EventId -and $completion.Rule -eq 'Lifecycle' -and
        $completion.Script -ceq $capture -and $completion.ActorSid -eq 'S-1-5-19') `
        'Request, notification and action IDs connect a queued action to its successful script'
    Assert-Lab ($retry.Code -contains 203 -and $retry.Code -contains 202 -and $retry.Code -contains 231 -and
        @($retry | Where-Object Code -eq 230 | Select-Object -ExpandProperty AttemptId -Unique).Count -eq 3 -and
        @($audit | Where-Object { $_.Outcome -eq 'TimedOut' -and $_.Rule -eq 'Timeout' }).Count -eq 1) `
        'Retained failures, timeouts and a successful retry have distinct execution attempts'
    $unchosen = @(Get-LabOperation CertTailorExit (200,221,224,225,230,231) $started |
        Where-Object RequestId -eq $unassigned.Id)
    $ordinaryRules = Get-LabOperation CertTailorExit 224 $started | Where-Object RequestId -eq $ordinary.Id
    Assert-Lab ($unchosen.Code -contains 221 -and $unchosen.Code -notcontains 200 -and
        $unchosen.Code -notcontains 225 -and $ordinaryRules.Matched -contains 'False') `
        'Unassigned templates and unmatched rules explain why an action was skipped'
    Assert-Lab (!(($audit.Text -join ' ') -match [regex]::Escape("Exit-$tag")) -and
        !(($audit.Text -join ' ').Contains($row.Der))) 'Operational logs omit request values, script exceptions and DER'
    $admin.RevokeCertificate($ca,$issued.Certificate.SerialNumber,4,0)
    Wait-Exit { @(Captures | Where-Object { $_.Id -eq $issued.Id -and $_.Event -eq 'Revoked' }).Count }
    $revoked = Captures | Where-Object { $_.Id -eq $issued.Id -and $_.Event -eq 'Revoked' }
    Assert-Lab ($revoked.Reason -eq 4 -and $revoked.Effective -and $revoked.Thumbprint -eq $row.Thumbprint) `
        'Revocation carries the reason, effective time and original certificate'

    # Restore just the certificate created by this test, exercising a real imported row without an original requester.
    if ($ordinary.Id -le 0 -or !$ordinary.Certificate) { throw 'Missing disposable import fixture.' }
    $raw = $ordinary.Certificate.RawData
    [IO.File]::WriteAllBytes("$fixture\Import.cer",$raw)
    if ($admin.DeleteRow($ca,0,0,0,$ordinary.Id) -ne 1) { throw 'Could not prepare the disposable import row.' }
    $imported = $admin.ImportCertificate($ca,[Convert]::ToBase64String($raw),1)
    Wait-Exit { @(Captures | Where-Object { $_.Id -eq $imported -and $_.Event -eq 'Imported' }).Count }
    $record = @(Captures | Where-Object { $_.Id -eq $imported -and $_.Event -eq 'Imported' })[0]
    Assert-Lab ($record.Thumbprint -ceq $ordinary.Certificate.Thumbprint) 'Imported certificate matches its template'

    Set-ItemProperty "$reg\PolicyModules\$policy" RequestDisposition 257
    Restart-LabCA $ca
    $null = [Runtime.InteropServices.Marshal]::ReleaseComObject($admin)
    $admin = New-Object -ComObject CertificateAuthority.Admin
    $client = New-Object -ComObject CertificateAuthority.Request
    $pending = Request-LabCertificate User
    $null = $admin.DenyRequest($ca,$pending.Id)
    $next = Request-LabCertificate User
    $null = $admin.ResubmitRequest($ca,$next.Id)
    $retrieved = $client.RetrievePending($next.Id,$ca)
    Wait-Exit {
        $events = @(Captures)
        @($events | Where-Object { $_.Id -eq $pending.Id -and $_.Event -eq 'Denied' }).Count -and
            @($events | Where-Object { $_.Id -eq $next.Id -and $_.Event -eq 'Retrieved' }).Count
    }
    $records = @(Captures | Where-Object { $_.Id -eq $pending.Id })
    Assert-Lab ($pending.Disposition -eq 5 -and $records.Event -contains 'Pending' -and
        $records.Event -contains 'Denied' -and !@($records | Where-Object Thumbprint).Count) `
        'Pending and administratively denied requests deliver metadata without signed certificate bytes'
    Assert-Lab ($retrieved -eq 3) 'Retrieving a resubmitted request emits its own script event'
    Wait-Exit { Get-LabOperation CertTailorExit 231 $started | Where-Object {
        $_.RequestId -eq $next.Id -and $_.Event -eq 'Retrieved'
    } }
    $completed = @(Get-LabOperation CertTailorExit 231 $started | Where-Object Script -ceq $capture |
        Select-Object -ExpandProperty Event -Unique)
    Assert-Lab (!(Compare-Object @('Issued','Pending','Denied','Revoked','Retrieved','Imported') $completed)) `
        'All six certificate events have a successful delivery record'

    # A managed service account replaces Local Service for the dispatcher, its actions and existing queue files.
    $worker = (Get-ADServiceAccount CTExitWorker -Server localhost).SID.Value
    $managedRules = $xml.Replace('<ExitRules ','<ExitRules serviceAccount="CTLAB\CTExitWorker$" ')
    [IO.File]::WriteAllText("$fixture\Managed.xml",$managedRules)
    Stop-Service CertSvc
    try
    {
        & powershell.exe -NoProfile -NonInteractive -File $registration -RulesPath "$fixture\Managed.xml" `
            -ScriptsPath "$fixture\Scripts"
        if ($LASTEXITCODE) { throw 'Could not register the managed service account dispatcher.' }
        Restart-LabCA $ca
        $managed = Request-LabCertificate User 'CN=Managed Exit Test'
        $isManaged = { $_.RequestId -eq $managed.Id -and $_.Rule -eq 'Lifecycle' }
        Wait-Exit { Get-LabOperation CertTailorExit 231 $started | Where-Object $isManaged }
        $done = Get-LabOperation CertTailorExit 231 $started | Where-Object $isManaged
        $run = Captures | Where-Object { $_.Id -eq $managed.Id -and $_.Rule -eq 'Lifecycle' }
        $grants = @((Get-Acl "$install\Queue\Pending").GetAccessRules($true,$false,
            [Security.Principal.SecurityIdentifier]).IdentityReference.Value)
        Assert-Lab ($run.Worker -ceq $worker -and $done.ActorSid -eq $worker -and $grants -contains $worker -and
            $grants -notcontains 'S-1-5-19') 'A managed service account runs the dispatcher and its actions'
    }
    finally
    {
        Stop-Service CertSvc
        & powershell.exe -NoProfile -NonInteractive -File $registration -RulesPath "$fixture\Rules.xml" `
            -ScriptsPath "$fixture\Scripts"
        if ($LASTEXITCODE) { throw 'Could not restore the Local Service dispatcher.' }
    }
}
finally
{
    foreach ($com in $admin,$client)
    {
        if ($com) { $null = [Runtime.InteropServices.Marshal]::ReleaseComObject($com) }
    }
    Stop-Service CertSvc
    Set-ItemProperty "$reg\PolicyModules\$policy" RequestDisposition $disposition
    if ($original) { [IO.File]::WriteAllBytes($rules,[Convert]::FromBase64String($original)) }
    if ($prior -notcontains 'CertTailor.Exit')
    {
        & powershell.exe -NoProfile -NonInteractive -File $registration -Disable
        if ($LASTEXITCODE) { throw 'Could not restore exit selection.' }
    }
    foreach ($name in $capture,$fail,$slow) { [IO.File]::Delete((Join-Path "$install\Scripts" $name)) }
    if (!$original -and [IO.File]::Exists($rules)) { [IO.File]::WriteAllText($rules,'<ExitRules/>') }
    [IO.File]::Delete($marker)
    Restart-LabCA $ca
}
