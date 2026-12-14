param([Parameter(Mandatory)][string]$Release, [Parameter(Mandatory)][string]$WorkingDirectory)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot EditorControls.ps1)
$stage=$WorkingDirectory
$trace=Join-Path $stage 'steps.log'
[IO.File]::WriteAllText($trace,'')

$null=[Reflection.Assembly]::LoadFrom((Join-Path $release 'CertTailor.dll'))
$app=[Reflection.Assembly]::LoadFrom((Join-Path $release 'CertTailor.Editor.exe'))
$flags=[Reflection.BindingFlags]'Instance,Public,NonPublic'
$start=Join-Path $stage 'Empty.xml'
[IO.File]::WriteAllText($start,'<CertificateRules/>')
$main=$app.GetType('CertTailor.Editor.EditorForm').GetConstructors($flags)[0].Invoke(@($start.ToString()))
$main.WindowStartupLocation='Manual'
$main.Left=-2200
$main.Top=50
$main.ShowInTaskbar=$false
$main.Opacity=0
function Criterion($rule,$attr,$comparison,$value){
    $go=Button $rule 'Match Criteria' 'Add…'
    Modal {Click $go} {param($f)
        Pick $f 'AD Attribute' $attr
        Pick $f 'Comparison' $comparison
        if($value){(Control $f '' TextBox Value).Text=$value}
    }
}
function Transform($rule,$kind,$fill){
    $go=Button $rule 'Transformations' 'Add…'
    Modal {Click $go} {param($f)
        Pick $f 'Transformation' $kind
        & $fill $f
    }
}
function Assign($main,$template,$selected){
    $go=Button $main 'Certificate Templates' 'Add…'
    Modal {Click $go} {param($f)
        $browse = Button $f '' 'Browse Active Directory…'
        Click $browse
        Wait-Ui { $browse.IsEnabled } 30 { "Loading template $template." }
        $picker = Control $f '' ComboBox 'Template Name or OID'
        $index = $picker.Items.IndexOf($template)
        if ($index -lt 0) { throw "The assignment picker did not load $template from AD." }
        $picker.IsDropDownOpen = $false
        $picker.SelectedIndex = $index
        if ($template -eq 'EFS')
        {
            Pick $f 'Target Account Lookup' 'Match a Request Property'
            Pick $f 'Request Property' 'Subject.EMail'
            Pick $f 'AD Lookup Attribute' 'mail'
        }
    }
    $go=Button $main 'Assigned Rules' 'Choose Rules…'
    Modal {Click $go} {param($f)
        $choices=Control $f '' ListBox 'Rules Assigned to Template'
        foreach($name in $selected){
            $check = $choices.Items | Where-Object Tag -eq $name
            if (!$check) { throw "Rule '$name' was not offered." }
            $check.IsChecked = $true
        }
    }
}
try{
    $main.Show()
    Pump
    $go=Button $main '' 'New Rule…'
    Modal {Click $go} {param($f)
        (Control $f '' TextBox 'Rule Name').Text='Directory Subject'
        (Control $f '' CheckBox 'Audit Only').IsChecked=$true
        Pick $f 'Match Mode' 'Any Condition'
        Criterion $f department 'Starts With' eng
        Criterion $f department Equals Research
        Transform $f 'Set Subject Field' {param($d)
            Pick $d 'Subject Field' 'Organizational Unit'
            Pick $d 'AD Attribute' 'department'
        }
        Transform $f 'Set Subject Field' {param($d)
            Pick $d 'Subject Field' 'Organization'
            Pick $d 'Value Source' 'Fixed Value'
            (Control $d '' TextBox 'Fixed Value').Text = 'Example Company'
        }
    }
    Modal {Click $go} {param($f)
        (Control $f '' TextBox 'Rule Name').Text='Employee Details'
        Criterion $f employeeID 'Is Present' $null
        Criterion $f mail 'Ends With' '@ctlab.test'
        Transform $f 'Limit Validity in Days' {param($d) (Control $d '' TextBox 'Maximum Days').Text='90'}
        Transform $f 'Set Extension' {param($d)
            (Control $d '' TextBox 'Extension OID').Text = '1.3.6.1.4.1.32473.1.1'
            Pick $d 'AD Attribute' 'employeeID'
        }
    }
    $tab=$main.FindName('tabs')
    $tab.SelectedIndex=1
    Assign $main User @('Directory Subject','Employee Details')
    Click (Button $main 'Assigned Rules' 'Move Down')
    $setting=$main.GetType().GetField('globalCatalog',$flags).GetValue($main)
    Click $setting
    Click ($main.FindName('auditOnly'))
    Assign $main EFS @('Directory Subject')
    $tab.SelectedIndex=0
    $list=Control $main '' DataGrid 'Rule Library'
    $list.SelectedIndex=0
    $go=Button $main '' 'Edit Rule…'
    Modal {Click $go} {param($f)
        if (!(Control $f '' CheckBox 'Audit Only').IsChecked) { throw 'Lost the rule audit setting.' }
        (Control $f '' TextBox 'Rule Name').Text='Engineering Subject'
    }
    $target=Join-Path $stage 'UI-Rules.xml'
    $main.GetType().GetMethod('SaveTo',$flags).Invoke($main,@($target.ToString()))
    [xml]$xml=[IO.File]::ReadAllText($target)
    $rules = $xml.CertificateRules
    $user = ($rules.Template | Where-Object id -eq User).Apply.rule
    $efs = ($rules.Template | Where-Object id -eq EFS).Apply.rule
    $mapping = $rules.Template | Where-Object id -eq EFS
    if ($mapping.lookupRequestProperty -ne 'Subject.EMail' -or $mapping.lookupUserAttribute -ne 'mail')
    {
        throw 'The per-template target account lookup was not saved.'
    }
    $names = $rules.Rule.name -join ','
    if ($rules.useGlobalCatalog -ne 'true' -or $rules.auditOnly -ne 'true' -or
        $rules.Rule[0].auditOnly -ne 'true' -or $rules.Rule[1].auditOnly -or
        $names -ne 'Engineering Subject,Employee Details' -or
        ($user -join ',') -ne 'Employee Details,Engineering Subject' -or $efs -ne 'Engineering Subject')
    {
        throw 'Saved assignments do not match the editor selections.'
    }
    'PASS Create, assign, reorder, rename and save rules using the native editor controls'
    'PASS Template assignment picker loads directory templates in both lookup modes'
    'PASS Configure a per-template request-to-account lookup using the native controls'
} finally {Close-TestWindow $main}
