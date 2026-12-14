param([Parameter(Mandatory)][string]$Release, [Parameter(Mandatory)][string]$WorkingDirectory)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot Enrollment.ps1)
. (Join-Path $PSScriptRoot EditorControls.ps1)
$trace = Join-Path $WorkingDirectory PreviewSteps.log
$null = [Reflection.Assembly]::LoadFrom((Join-Path $Release 'CertTailor.dll'))
$app = [Reflection.Assembly]::LoadFrom((Join-Path $Release 'CertTailor.Editor.exe'))
$flags = [Reflection.BindingFlags]'Instance,Public,NonPublic'
$type = $app.GetType('CertTailor.Editor.EditorForm')
$path = [IO.Path]::Combine($WorkingDirectory, 'PreviewRules.xml')
Copy-Item -LiteralPath (Join-Path $Release 'Rules.example.xml') -Destination $path -Force
$form = $type.GetConstructors($flags)[0].Invoke(@($path))

function Field($Control, [string]$Name) { $Control.GetType().GetField($Name, $flags).GetValue($Control) }
function Search([string]$Text)
{
    $query.Text = $Text
    Click $search
    Wait-Ui { $search.IsEnabled } 40 { $status.Text }
    $user.IsDropDownOpen = $false
}
function Evaluate
{
    Click $run
    Wait-Ui { $run.IsEnabled } 40 { $status.Text }
}
function Value([string]$Name)
{
    foreach ($row in $grid.Items)
    {
        if ($row.First -eq $Name) { return $row.Second }
    }
}

try
{
    $form.ShowInTaskbar = $false
    $form.Opacity = 0
    $form.Show()
    Pump
    $tabs = $form.FindName('tabs')
    $tabs.SelectedIndex = 2
    $pane = Field $form preview
    $query = Field $pane query
    $search = Field $pane search
    $user = Field $pane user
    $template = Field $pane template
    $run = Field $pane run
    $grid = Field $pane values
    $rules = Field $pane matches
    $status = Field $pane status
    $setting = Field $form globalCatalog
    $initialHash = (Get-FileHash -LiteralPath $path).Hash
    Search 'ctcatalog'
    Assert-Lab (!$setting.IsChecked -and $user.Items.Count -eq 1 -and $user.SelectedIndex -eq 0) `
        'Editor defaults to domain searches'
    Evaluate
    Assert-Lab ($rules.Items.Count -eq 2 -and $rules.Items[0].Second -eq 'No Match' -and
        !(Value 'Subject / Organizational Unit')) 'Editor shows nonmatching rules without unearned values'
    Click $setting
    Assert-Lab (!$run.IsEnabled -and !$user.Items.Count -and !$grid.Items.Count) `
        'Changing lookup mode clears old results'
    Search 'ctcatalog'
    Assert-Lab ($user.Items.Count -eq 2 -and $user.SelectedIndex -lt 0 -and !$run.IsEnabled) `
        'Forest picker disambiguates same-name accounts'
    $user.SelectedIndex = if ($user.Items[0].ToString().Contains('@branch.')) { 0 } else { 1 }
    Evaluate
    $valid = (Value 'Subject / Organizational Unit') -eq 'Engineering' -and
        (Value '1.3.6.1.4.1.32473.1.1') -match 'BR-42' -and (Value 'Validity Limits') -match '90 days' -and
        $status.Text -like '*ct-child.branch.ctlab.test*'
    Assert-Lab $valid 'Unsaved GC preview resolves the selected child user and reports full-replica values'

    $doc = Field $form document
    $doc.Root.Element('Rule').Element('Subject').SetAttributeValue('name', 'Title')
    $absent = [Xml.Linq.XElement]::Parse(@'
<Rule name="Missing department"><When attribute="department" exists="false"/>
<Subject name="Organization" value="Unexpected"/></Rule>
'@)
    $doc.Root.Element('Template').AddBeforeSelf($absent)
    $doc.Root.Element('Template').Add([Xml.Linq.XElement]::Parse('<Apply rule="Missing department"/>'))
    $type.GetMethod('Changed', $flags).Invoke($form, @())
    Evaluate
    $valid = (Value 'Subject / Title') -eq 'Engineering' -and $rules.Items[2].Second -eq 'No Match' -and
        (Get-FileHash -LiteralPath $path).Hash -eq $initialHash
    Assert-Lab $valid 'Draft preview uses unsaved rules and safely evaluates absent noncatalog attributes'
    $type.GetMethod('SaveTo', $flags).Invoke($form, @($path))
    $type.GetMethod('StartDocument', $flags).Invoke($form, @($path))
    $stored = ([xml]([IO.File]::ReadAllText($path))).CertificateRules.useGlobalCatalog
    Assert-Lab ($setting.IsChecked -and $stored -eq 'true') 'The editor saves and reopens its catalog setting'
    $browse = Field $pane browse
    Click $browse
    Wait-Ui { $browse.IsEnabled } 40 { $status.Text }
    $template.IsDropDownOpen = $false
    $template.SelectedItem = 'EFS'
    Search 'CTBRANCH\ctcatalog'
    Evaluate
    $empty = !$rules.Items.Count -and $grid.Items.Count -eq 2 -and $status.Text -match 'no assigned rules'
    Assert-Lab ($empty -and $status.Text -notlike '*supplied the account data*') `
        'Unassigned forest template shows estimated dates without reading the selected user'
    Click $run
    Click $setting
    Search 'zz-missing-catalog-user'
    Assert-Lab (!$user.Items.Count -and !$run.IsEnabled -and !$grid.Items.Count) `
        'Late responses cannot populate another lookup mode'

    # A draft with an unavailable subject field must fail before its policy script runs.
    $marker = Join-Path $WorkingDirectory 'PreviewScriptRan'
    $draft = [Xml.Linq.XDocument]::Parse(@"
<CertificateRules><Rule name="Draft"><Script>[IO.File]::WriteAllText('$marker','ran')</Script>
<Subject name="UnstructuredAddress" value="Lab"/></Rule><Template id="User"><Apply rule="Draft"/></Template>
<Template id="EFS" lookupRequestProperty="Subject.CommonName" lookupUserAttribute="cn"/></CertificateRules>
"@)
    $type.GetMethod('SetDocument', $flags).Invoke($form,@($draft,$null,$null))
    $template.SelectedItem = 'EFS'
    Assert-Lab (!(Field $pane request).IsVisible) 'An empty assignment hides unused request properties'
    $template.SelectedItem = 'User'
    Search 'CTBRANCH\ctcatalog'
    Evaluate
    Assert-Lab ($status.Text -match 'preflight failed' -and !$grid.Items.Count -and ![IO.File]::Exists($marker)) `
        'Local CA preflight prevents a policy script from running in an unusable draft'

    # A common name and OID can point to the same template even when their rules handle different events.
    $config = (Get-ADRootDSE -Server localhost).configurationNamingContext
    $userType = Get-ADObject -Server localhost -SearchBase $config -Properties msPKI-Cert-Template-OID `
        -LDAPFilter '(&(objectClass=pKICertificateTemplate)(cn=User))'
    $aliases = [Xml.Linq.XDocument]::Parse(@"
<ExitRules><Rule name="Wait" events="Pending" script="Wait.ps1"/><Rule name="Issue" events="Issued" script="Issue.ps1"/>
<Template id="User"><Apply rule="Wait"/></Template>
<Template id="$($userType.'msPKI-Cert-Template-OID')"><Apply rule="Issue"/></Template></ExitRules>
"@)
    $type.GetMethod('SetDocument', $flags).Invoke($form,@($aliases,$null,$null))
    $template.SelectedItem = 'User'
    Evaluate
    Assert-Lab ($status.Text -like '*both its common name and OID*' -and !$grid.Items.Count) `
        'Exit preview reports conflicting template aliases across event types'

    # Preview the rules and lifetime of the template that the request would receive.
    $selecting = [Xml.Linq.XDocument]::Parse(@"
<CertificateRules><Rule name="Mail"><When requestProperty="Subject.OrgUnit" equals="Mail"/><UseTemplate id="EFS"/></Rule>
<Rule name="Cap"><When requestProperty="Subject.Title" exists="false"/><MaxValidity days="10"/></Rule>
<Rule name="Requested"><MaxValidity days="20"/></Rule>
<Template id="User"><Apply rule="Requested"/><Apply rule="Mail"/></Template>
<Template id="EFS"><Apply rule="Cap"/></Template></CertificateRules>
"@)
    $type.GetMethod('SetDocument', $flags).Invoke($form,@($selecting,$null,$null))
    $template.SelectedItem = 'User'
    function Sample([hashtable]$Values)
    {
        Modal { Click (Field $pane request) } { param($dialog)
            foreach ($name in $Values.Keys) { (Control $dialog '' TextBox $name).Text = $Values[$name] }
        }
        Evaluate
    }
    Sample @{ 'Subject.OrgUnit'='Mail' }
    Assert-Lab ($status.Text -like '*Subject.Title*' -and !$grid.Items.Count) `
        'Preview asks for the request properties of the selected template'
    Sample @{ 'Subject.OrgUnit'='Mail'; 'Subject.Title'='' }
    Assert-Lab ((Value 'Certificate Template') -eq 'EFS' -and (Value 'Validity Limits') -match ' 10 days' -and
        (@($rules.Items | ForEach-Object { $_.First + '/' + $_.Second }) -join ',') -eq 'Mail/Matched,Cap/Matched') `
        'Preview applies only the rules of the selected template'
    Sample @{ 'Subject.OrgUnit'='Other' }
    Assert-Lab (!(Value 'Certificate Template') -and (Value 'Validity Limits') -match ' 20 days' -and
        $status.Text -like 'No template selection rule matched.*') 'Preview keeps the requested template without a match'

    # Capture the displayed fields now, while the CA is stopped, for comparison with each signed child certificate.
    $live = [Xml.Linq.XDocument]::Load((Join-Path $PSScriptRoot MatchedRequest.xml))
    $type.GetMethod('SetDocument', $flags).Invoke($form, @($live,$null,$null))
    Search 'CTBRANCH\ctcatalog'
    Evaluate
    Assert-Lab (!$grid.Items.Count -and $status.Text -like '*Request Properties*') `
        'Missing preview request input is reported before evaluation'
    $sampleButton = Field $pane request
    $form.Width = $form.MinWidth
    $form.Height = $form.MinHeight
    $form.UpdateLayout()
    $corner = $sampleButton.TranslatePoint([Windows.Point]::new(0,0),$pane)
    $center = [Windows.Point]::new($sampleButton.ActualWidth / 2,$sampleButton.ActualHeight / 2)
    $hit = [Windows.Media.VisualTreeHelper]::HitTest($pane,$sampleButton.TranslatePoint($center,$pane)).VisualHit
    while ($hit -and $hit -ne $sampleButton) { $hit = [Windows.Media.VisualTreeHelper]::GetParent($hit) }
    Assert-Lab ($sampleButton.IsVisible -and $hit -eq $sampleButton -and $corner.Y -ge 0 -and
        $corner.Y + $sampleButton.ActualHeight -le $pane.ActualHeight -and
        $corner.X + $sampleButton.ActualWidth -le $pane.ActualWidth) `
        'Request Properties is visible and clickable at the minimum preview size'
    Modal { Click $sampleButton } { param($dialog)
        (Control $dialog '' TextBox 'Subject.CommonName').Text = 'BR-42'
        (Control $dialog '' TextBox 'RequestID').Text = '42'
        (Control $dialog '' TextBox 'RequestType').Text = '256'
        (Control $dialog '' TextBox 'SubmittedWhen').Text = '2030-01-01T12:00:00Z'
    }
    $predictions = foreach ($mode in 'DC','GC')
    {
        if ($setting.IsChecked -ne ($mode -eq 'GC')) { Click $setting }
        $template.SelectedItem = 'DirectoryMetadataTest'
        Search 'CTBRANCH\ctcatalog'
        Evaluate
        $outcomes = @($rules.Items | ForEach-Object { $_.Second }) -join ','
        if ($outcomes -ne 'Matched,Matched,No Match,No Match,No Match')
        {
            throw "$mode preview returned '$outcomes'. $($status.Text)"
        }
        if ((Value 'Subject / Organization') -ne 'Lab Metadata' -or (Value '1.3.6.1.4.1.32473.1.1') -notmatch 'BR/42')
        {
            throw "$mode preview did not transform the template and user values."
        }
        $format = "yyyy-MM-dd HH:mm:ss 'UTC'"
        $culture = [Globalization.CultureInfo]::InvariantCulture
        $from = [datetime]::ParseExact((Value 'Valid From (Estimated UTC)'), $format, $culture)
        $until = [datetime]::ParseExact((Value 'Valid Until (Estimated UTC)'), $format, $culture)
        [pscustomobject]@{
            Mode = $mode
            OrgUnit = Value 'Subject / Organizational Unit'
            Organization = Value 'Subject / Organization'
            EmployeeId = ((Value '1.3.6.1.4.1.32473.1.1') -split '\r?\n')[0]
            Days = ($until - $from).TotalDays
        }
    }
    $capture = Join-Path $WorkingDirectory BranchPreview.json
    [IO.File]::WriteAllText($capture, ($predictions | ConvertTo-Json))
    Assert-Lab $true 'Preview distinguishes user, request and template properties and transitive group membership'
    Assert-Lab $true 'Captured the displayed transformations for both modes before issuance'

    # Keep the overview bounded and make the full extension accessible through the displayed action.
    $long = '0123456789abcdef' * 6000
    $draft = [Xml.Linq.XDocument]::Parse('<CertificateRules><Rule name="Full"><Extension oid="1.2.3.4" ' +
        'encoding="utf8" value="' + $long + '"/></Rule><Template id="User">' +
        '<Apply rule="Full"/></Template></CertificateRules>')
    $type.GetMethod('SetDocument',$flags).Invoke($form,@($draft,$null,$null))
    Search 'CTBRANCH\ctcatalog'
    Evaluate
    (Field $pane results).SelectedIndex = 1
    $row = $grid.Items | Where-Object First -eq '1.2.3.4'
    $grid.CurrentCell = [Windows.Controls.DataGridCellInfo]::new($row.PSObject.BaseObject,$grid.Columns[1])
    Pump
    $details = Field $pane valueDetails
    Assert-Lab ($details.IsVisible -and $row.ShortValue.Length -le 320) `
        'Large extension values offer a visible full-value action'
    Modal { Click $details } { param($dialog)
        $text = Control $dialog '' TextBox 'Full Certificate Value'
        if (!$text.IsReadOnly -or !$text.Text.StartsWith($long) -or $text.Text -cne $row.Second)
        {
            throw 'Full extension text was lost.'
        }
    } Close
    Assert-Lab $true 'The full-value dialog retains all 96,000 input characters and extension metadata'
}
finally { Close-TestWindow $form }
