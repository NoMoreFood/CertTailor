param([Parameter(Mandatory)][string]$Release, [Parameter(Mandatory)][string]$WorkingDirectory, [switch]$Installed)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot EditorControls.ps1)
. (Join-Path $PSScriptRoot Enrollment.ps1)
$trace = Join-Path $WorkingDirectory ExitEditorSteps.log
$null = [Reflection.Assembly]::LoadFrom((Join-Path $Release 'CertTailor.dll'))
$app = [Reflection.Assembly]::LoadFrom((Join-Path $Release 'CertTailor.Editor.exe'))
$flags = [Reflection.BindingFlags]'Instance,Public,NonPublic'
$type = $app.GetType('CertTailor.Editor.EditorForm')
$path = if ($Installed) { Join-Path $env:ProgramFiles 'CertTailor\Exit\ExitRules.xml' }
    else { Join-Path $Release 'ExitRules.example.xml' }
$draft = Join-Path $WorkingDirectory 'ExitDraft.xml'
$started = Get-Date
$form = $type.GetConstructors($flags)[0].Invoke(@($path.ToString()))
try
{
    $form.Opacity = 0
    $form.ShowInTaskbar = $false
    $form.Show()
    Pump
    if ($Installed)
    {
        # Rule-only saves can run during a batch. Switching its principal must wait until the dispatcher is idle.
        $save = $type.GetMethod('SaveTo',$flags)
        $document = $type.GetField('document',$flags).GetValue($form)
        $original = [IO.File]::ReadAllBytes($path)
        $lockPath = Join-Path (Split-Path -LiteralPath $path) 'Queue\Pending\.dispatcher.lock'
        $lock = [IO.File]::Open($lockPath,'OpenOrCreate','ReadWrite','None')
        try
        {
            $save.Invoke($form,@($path.ToString()))
            $before = (Get-FileHash -LiteralPath $path).Hash
            $document.Root.SetAttributeValue([Xml.Linq.XName]'serviceAccount','CTLAB\CTExitWorker$')
            $blocked = $false
            try { $save.Invoke($form,@($path.ToString())) }
            catch { $blocked = ($_.Exception.GetBaseException().HResult -band 0xffff) -in 32,33 }
            Assert-Lab ($blocked -and $before -ceq (Get-FileHash -LiteralPath $path).Hash) `
                'The live exit editor saves rule edits during a batch and preserves XML on a busy account change'
        }
        finally { $lock.Dispose(); [IO.File]::WriteAllBytes($path,$original) }
        return
    }
    $library = $form.FindName('library')
    $opened = $form.FindName('policy').Visibility -eq 'Collapsed' -and
        $library.Columns[2].Header -eq 'PowerShell Action' -and $library.Items.Count -eq 1
    Assert-Lab $opened 'Exit rule library opens'
    Modal { Click ($form.FindName('editRule')) } { param($dialog)
        (Control $dialog '' TextBox 'Script File').Text = 'Preview Only.ps1'
        (Control $dialog '' TextBox 'Timeout (Seconds)').Text = '45'
        (Control $dialog '' CheckBox 'Pending').IsChecked = $true
    }
    Modal { Click ($form.FindName('exitMetadata')) } { param($dialog)
        (Control $dialog '' TextBox 'Account Attributes').Text = 'mail cn'
        (Control $dialog '' TextBox 'Service Account').Text = ' CTLAB\CTExitWorker$ '
    }
    $type.GetMethod('SaveTo',$flags).Invoke($form,@($draft.ToString()))
    $doc = [xml][IO.File]::ReadAllText($draft)
    $rule = $doc.ExitRules.Rule
    Assert-Lab ($rule.script -ceq 'Preview Only.ps1' -and $rule.events -match 'Pending' -and
        $rule.timeoutSeconds -eq 45 -and $doc.ExitRules.userAttributes -ceq 'mail cn' -and
        $doc.ExitRules.serviceAccount -ceq 'CTLAB\CTExitWorker$' -and
        $doc.ExitRules.Template.Apply.rule -ceq $rule.name) `
        'Script, selected events, settings and assignments survive a WPF edit and save'

    $form.FindName('tabs').SelectedIndex = 2
    $pane = $form.FindName('previewTab').Content
    $pane.FindName('query').Text = 'Administrator'
    Click ($pane.FindName('search'))
    $diagnostic = { $pane.FindName('status').Text }
    Wait-Ui { $pane.FindName('search').IsEnabled -and $pane.FindName('user').Items.Count } 30 $diagnostic
    $pane.FindName('user').SelectedIndex = 0
    $pane.FindName('user').IsDropDownOpen = $false
    $picker = $pane.FindName('eventKind')
    $picker.SelectedItem = 'Pending'
    Click ($pane.FindName('run'))
    Wait-Ui { $pane.FindName('run').IsEnabled } 30 $diagnostic
    $rows = $pane.FindName('values').Items
    Assert-Lab ($rows.Count -eq 1 -and $rows[0].Second -ceq 'Preview Only.ps1' -and $rows[0].First -ceq 'Pending') `
        'Exit preview projects an uninstalled script without executing it'
    $picker.SelectedItem = 'Imported'
    Assert-Lab (!$rows.Count) 'Changing events clears the old exit projection'
    Click ($pane.FindName('run'))
    Wait-Ui { $pane.FindName('run').IsEnabled } 30 $diagnostic
    Assert-Lab (!$rows.Count -and $pane.FindName('status').Text -like '*0 of 0*') 'Unsubscribed event has no actions'
    $audit = @(Get-LabOperation CertTailor (402,405,407,411,412) $started)
    $saved = $audit | Where-Object { $_.Code -eq 402 -and $_.File -eq $draft }
    $session = @($audit | Where-Object SessionId -eq $saved.SessionId)
    $search = $session | Where-Object Code -eq 411
    $operatorSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    Assert-Lab ($saved.Target -eq 'File' -and $saved.ActorSid -eq $operatorSid -and
        $session.Code -contains 407 -and $search.Results -ge 1 -and
        $session.Operation -contains 'EditRule' -and $session.Operation -contains 'ExitMetadata' -and
        $search.Text -notmatch 'Administrator' -and @($session | Where-Object {
            $_.Code -eq 412 -and $_.Event -eq 'Pending' -and $_.Outcome -eq 'Completed' -and $_.Outputs -eq '1'
        }).Count -eq 1) `
        'One editor session records open, draft edits, save, directory search and exit preview'

    # Follow a real save through the local Application log, including rapid filter changes and an empty result.
    $form.FindName('eventsTab').IsSelected = $true
    Pump
    $viewer = $form.FindName('eventsTab').Content
    $records = $viewer.FindName('records')
    $details = $viewer.FindName('details')
    $diagnostic = { $viewer.FindName('status').Text }
    $viewer.FindName('eventId').Text = '412'
    $viewer.FindName('find').Text = $saved.SessionId
    $viewer.FindName('eventId').Text = '402'
    Wait-Ui { $records.Items.Count -eq 1 -and $records.SelectedItem.Record -eq $saved.Record } 15 $diagnostic
    Assert-Lab ($details.Text.Contains($draft) -and $viewer.FindName('copy').IsVisible) `
        'The event viewer finds the saved file and selects the matching event for this editor session'
    $viewer.FindName('requestId').Text = '1'
    Click ($viewer.FindName('refresh'))
    Wait-Ui { (& $diagnostic) -like '*No matching events*' } 15 $diagnostic
    Assert-Lab (!$records.Items.Count -and !$details.Text -and !$viewer.FindName('copy').IsVisible) `
        'Request filters exclude unrelated activity and clear previous event details'
    $form.FindName('tabs').SelectedIndex = 0
    Click ($form.FindName('newExit'))
    $new = !$library.Items.Count -and $form.Title -like '*Untitled Exit Rules*'
    Assert-Lab $new 'New Exit Rules starts an empty exit file'
}
finally { Close-TestWindow $form }
