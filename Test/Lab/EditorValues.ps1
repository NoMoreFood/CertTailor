param([Parameter(Mandatory)][string]$Release, [Parameter(Mandatory)][string]$WorkingDirectory)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot EditorControls.ps1)
$null = [Reflection.Assembly]::LoadFrom((Join-Path $Release 'CertTailor.dll'))
$app = [Reflection.Assembly]::LoadFrom((Join-Path $Release 'CertTailor.Editor.exe'))
$instance = [Reflection.BindingFlags]'Instance,Public,NonPublic'
$entry = $app.GetType('CertTailor.Editor.EntryDialog')
$kind = $app.GetType('CertTailor.Editor.EntryKind')
$formType = $app.GetType('CertTailor.Editor.EditorForm')

function QuietShow($Form)
{
    $Form.ShowInTaskbar = $false
    $Form.Opacity = 0
    $Form.Show()
    Pump
}

function Semantic($Element)
{
    $attrs = $Element.Attributes() | Sort-Object { $_.Name.LocalName } |
        ForEach-Object { $_.Name.LocalName+'='+$_.Value }
    $children = $Element.Elements() | ForEach-Object { Semantic $_ }
    return $Element.Name.LocalName + '(' + ($attrs -join ',') + ')' + ($children -join '|') + '|' + $Element.Value
}

# Round-trip the values through the controls, allowing an equivalent XML attribute order.
$san = '<SubjectAlternativeName critical="false"><Email attribute="mail"/><Upn attribute="userPrincipalName"/>' +
    '<Dns value="test.example"/><Ip value="192.0.2.10"/><Uri value="https://example.test/"/></SubjectAlternativeName>'
$inputs = @(
    '<Subject name="OrgUnit" attribute="department"/>',
    '<NotBefore value="2030-01-01T00:00:00Z"/>',
    '<NotAfter attribute="accountExpires"/>','<MaxValidity days="35"/>',
    '<Extension oid="1.2.3.4" encoding="der" critical="true" value="AgEB"/>',
    '<Extension oid="1.2.3.5" encoding="octets" attribute="objectGUID" critical="false"/>',
    '<Extension oid="1.2.3.5" encoding="ia5" value="abc"/>','<RemoveExtension oid="1.2.3.6"/>',$san,
    '<AddExtendedKeyUsage oid="1.3.6.1.4.1.32473.1.5590080.1234567"/>',
    '<RemoveExtendedKeyUsage oid="1.3.6.1.4.1.32473.1.15"/>',
    '<AddSubjectAlternativeName><Dns value="extra.example.test"/></AddSubjectAlternativeName>',
    '<RemoveSubjectAlternativeName critical="false"><Email attribute="mail"/></RemoveSubjectAlternativeName>',
    '<KeyUsage flags="KeyAgreement EncipherOnly" operation="set" critical="true"/>',
    '<KeyUsage flags="DigitalSignature" operation="add"/>',
    '<ChangePolicyOid policy="application" operation="add" oid="1.3.6.1.4.1.32473.1.16"/>',
    '<ChangePolicyOid policy="issuance" operation="remove" oid="1.3.6.1.4.1.32473.1.17"/>',
    '<UseTemplate id="CT VPN Device"/>',
    '<When attribute="department" notEquals="Test"/>','<When attribute="memberOf" contains="Team"/>',
    '<When attribute="employeeID" exists="false"/>','<Email attribute="mail"/>','<Uri value="https://example.test/"/>',
    '<When templateAttribute="pKIExtendedKeyUsage" equals="1.3.6.1.5.5.7.3.4"/>',
    '<When requestProperty="Subject.CommonName" startsWith="BR-"/>',
    '<When attribute="memberOf" inChain="CN=Review,DC=ctlab,DC=test"/>',
    '<Subject name="OrgUnit" templateAttribute="displayName" pattern="^Site (.+)$" replacement="$1"/>',
    '<Email attribute="mail" pattern="^old-" replacement=""/>',
    ('<Script requestProperties="RequesterName" userAttributes="mail" templateAttributes="cn" ' +
        'timeoutSeconds="5">  @{}  </Script>'))
foreach ($inputXml in $inputs)
{
    $item = [Xml.Linq.XElement]::Parse($inputXml)
    $mode = 'Transformation'
    if ($item.Name.LocalName -eq 'When') { $mode = 'Condition' }
    elseif ($item.Name.LocalName -in 'Email','Uri') { $mode = 'AlternativeName' }
    $form = $entry.GetConstructors($instance)[0].Invoke(@([enum]::Parse($kind,$mode),$item))
    try
    {
        QuietShow $form
        if ($item.Name.LocalName -in 'AddExtendedKeyUsage','RemoveExtendedKeyUsage','ChangePolicyOid' -and
            ($entry.GetField('oid',$instance).GetValue($form).Visibility -ne 'Visible' -or
             $entry.GetField('encoding',$instance).GetValue($form).Visibility -ne 'Collapsed' -or
             $entry.GetField('source',$instance).GetValue($form).Visibility -ne 'Collapsed'))
        {
            throw 'Usage and policy OID actions should use the OID field and hide encoded value inputs.'
        }
        if ($item.Name.LocalName -eq 'Script')
        {
            # A long script scrolls inside its field, and enlarging the dialog reveals more code.
            $code = Control $form '' TextBox 'Script'
            $code.Text = ("# Sample line`r`n" * 100) + $item.Value
            Pump
            $code.ScrollToEnd()
            Pump
            if ($code.VerticalOffset -le 0 -or $code.GetLastVisibleLineIndex() -ne $code.LineCount - 1)
            {
                throw 'The end of the script is not reachable inside the editor.'
            }
            if ($form.ActualHeight + 80 -le $form.MaxHeight)
            {
                $viewport = $code.ViewportHeight
                $form.SizeToContent = 'Manual'
                $form.Height = $form.ActualHeight + 80
                Pump
                if ($code.ViewportHeight -le $viewport) { throw 'Resizing did not expand the script editor.' }
            }
            $code.Text = $item.Value
        }
        $entry.GetMethod('Commit',$instance).Invoke($form,@())
        $result = $entry.GetProperty('Result',$instance).GetValue($form)
        if ((Semantic $result) -cne (Semantic $item)) { throw "Value changed from $inputXml to $result." }
    }
    finally { Close-TestWindow $form }
}
"PASS $($inputs.Length) criterion and transformation dialogs round-tripped"

# Preserve external edits, then recover using Save As and retry after the other writer releases its lock.
$path = [IO.Path]::Combine($WorkingDirectory,'concurrent.xml')
[IO.File]::Copy((Join-Path $WorkingDirectory 'UI-Rules.xml'),$path,$true)
$form = $formType.GetConstructors($instance)[0].Invoke(@($path))
try
{
    QuietShow $form
    [IO.File]::AppendAllText($path,[Environment]::NewLine+'<!-- external edit -->')
    $before = (Get-FileHash -LiteralPath $path).Hash
    $save = $formType.GetMethod('SaveTo',$instance)
    $caught = $false
    try { $save.Invoke($form,@($path)) }
    catch { $caught = $_.Exception.ToString().Contains('changed on disk') }
    if (!$caught -or (Get-FileHash -LiteralPath $path).Hash -ne $before) { throw 'External update was overwritten.' }

    $newPath = [IO.Path]::Combine($WorkingDirectory,'recovered.xml')
    $save.Invoke($form,@($newPath))
    $lock = [IO.File]::Open($newPath+'.CertTailor.lock','Create','Write','None')
    try
    {
        $caught = $false
        try { $save.Invoke($form,@($newPath)) }
        catch { $caught = $true }
        if (!$caught) { throw 'Simultaneous editor save was not blocked.' }
    }
    finally
    {
        $lock.Dispose()
        [IO.File]::Delete($newPath+'.CertTailor.lock')
    }
    $save.Invoke($form,@($newPath))
    'PASS External changes, concurrent save, Save As recovery and retry'

    $formType.GetMethod('LoadFile',$instance).Invoke($form,@($newPath.ToString(),$false))
    if ($form.FindName('library').SelectedIndex -ne 0 -or $form.FindName('assigned').SelectedIndex -lt 0)
    {
        throw 'Opening a second document lost the current rule or assignment selection.'
    }
    'PASS Opening a second populated document selects its own rules'

    # Reject an invalid embedded script before publishing any bytes to the installed policy file.
    $active = Join-Path $env:ProgramFiles 'CertTailor\Rules.xml'
    $original = [IO.File]::ReadAllBytes($active)
    $prior = (Get-FileHash -LiteralPath $active).Hash
    $document = $formType.GetField('document',$instance).GetValue($form)
    $invalid = [Xml.Linq.XElement]::Parse('<Script>if (</Script>')
    $document.Root.Element([Xml.Linq.XName]'Rule').Add($invalid)
    $rejected = $false
    try { $save.Invoke($form,@($active.ToString())) }
    catch { $rejected = $_.Exception.ToString().Contains('PowerShell script in rule') }
    finally
    {
        $invalid.Remove()
        if ((Get-FileHash -LiteralPath $active).Hash -ne $prior)
        {
            [IO.File]::WriteAllBytes($active,$original)
            throw 'A syntax error was published to the installed rules.'
        }
    }
    if (!$rejected) { throw 'The live policy editor did not report the PowerShell syntax error.' }
    'PASS Live editor syntax preflight preserves the installed policy'

    # A native confirmation has its own caption, even when its WPF owner already has an icon.
    Add-Type -Namespace CertTailorLab -Name Confirmation -ReferencedAssemblies System.Drawing -MemberDefinition @'
[DllImport("user32.dll")] static extern IntPtr GetWindow(IntPtr window, int relationship);
[DllImport("user32.dll")] static extern IntPtr SendMessage(IntPtr window, int message, IntPtr w, IntPtr l);
[DllImport("user32.dll")] static extern bool PostMessage(IntPtr window, int message, IntPtr w, IntPtr l);

static string Pixels(IntPtr window, int size)
{
    var icon = SendMessage(window, 0x007F, (IntPtr)size, IntPtr.Zero); // WM_GETICON
    if (icon == IntPtr.Zero) return null;
    using (var source = System.Drawing.Icon.FromHandle(icon))
    using (var bitmap = source.ToBitmap())
    using (var data = new System.IO.MemoryStream())
    {
        bitmap.Save(data, System.Drawing.Imaging.ImageFormat.Png);
        return Convert.ToBase64String(data.ToArray());
    }
}

public static bool CheckAndDecline(IntPtr owner, Action open)
{
    string small = Pixels(owner, 0), large = Pixels(owner, 1);
    int matched = 0;
    var wait = System.Diagnostics.Stopwatch.StartNew();
    using (var timer = new System.Threading.Timer(delegate {
        var dialog = GetWindow(owner, 6); // GW_ENABLEDPOPUP
        if (dialog == IntPtr.Zero || dialog == owner) return;
        if (small != null && large != null && small == Pixels(dialog, 0) && large == Pixels(dialog, 1))
            System.Threading.Interlocked.Exchange(ref matched, 1);
        else if (wait.Elapsed.TotalSeconds < 5) return;
        PostMessage(dialog, 0x0111, (IntPtr)7, IntPtr.Zero); // WM_COMMAND, IDNO
    }, null, 100, 100)) { open(); }
    return matched == 1;
}
'@
    $library = $form.FindName('library')
    $library.SelectedIndex = 0
    $count = $library.Items.Count
    $owner = [Windows.Interop.WindowInteropHelper]::new($form).Handle
    $branded = [CertTailorLab.Confirmation]::CheckAndDecline($owner,[action]{
        Click (Button $form '' 'Delete Rule')
    })
    if (!$branded -or $library.Items.Count -ne $count) { throw 'The delete confirmation or its icons changed.' }
    'PASS Native confirmation shows both editor icons and declining preserves the rule'
}
finally { Close-TestWindow $form }
