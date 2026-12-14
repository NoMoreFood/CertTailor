# Offscreen UI checks use the same window station as the guest's native dialogs.
if (![Environment]::UserInteractive)
{
    Add-Type -Namespace CertTailorLab -Name Desktop -MemberDefinition @'
[DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
public static extern IntPtr OpenWindowStation(string name, bool inherit, uint access);
[DllImport("user32.dll", SetLastError = true)]
public static extern bool SetProcessWindowStation(IntPtr station);
'@
    $station = [CertTailorLab.Desktop]::OpenWindowStation('WinSta0',$false,0x02000000)
    if ($station -eq [IntPtr]::Zero -or ![CertTailorLab.Desktop]::SetProcessWindowStation($station))
    {
        throw [ComponentModel.Win32Exception]::new()
    }
}
Add-Type -AssemblyName PresentationFramework,PresentationCore,WindowsBase,System.Xml.Linq
if (![Windows.Application]::Current) { $null = [Windows.Application]::new() }
[Windows.Application]::Current.ShutdownMode = 'OnExplicitShutdown'
$dispatcher = [Windows.Threading.Dispatcher]::CurrentDispatcher
$context = [Windows.Threading.DispatcherSynchronizationContext]::new($dispatcher)
[Threading.SynchronizationContext]::SetSynchronizationContext($context)

function Pump
{
    [Windows.Threading.Dispatcher]::CurrentDispatcher.Invoke(
        [Windows.Threading.DispatcherPriority]::ApplicationIdle,[action]{})
}
function Wait-Ui([scriptblock]$Ready, [int]$Seconds, [scriptblock]$Diagnostic)
{
    $timer = [Diagnostics.Stopwatch]::StartNew()
    do
    {
        Pump
        if (& $Ready) { return }
        Start-Sleep -Milliseconds 25
    } while ($timer.Elapsed.TotalSeconds -lt $Seconds)
    throw "Editor operation timed out. $(& $Diagnostic)"
}
function All($root)
{
    foreach ($child in [Windows.LogicalTreeHelper]::GetChildren($root))
    {
        if ($child -is [Windows.DependencyObject]) { $child; All $child }
    }
}
function Control($root,[string]$group,[string]$type,[string]$name)
{
    if ($group)
    {
        $root = @(All $root | Where-Object { $_ -is [Windows.Controls.GroupBox] -and $_.Header -like "$group*" })[0]
    }
    $items = @(All $root | Where-Object {
        $_.GetType().Name -eq $type -and ([Windows.Automation.AutomationProperties]::GetName($_) -eq $name -or
            ($_.Content -is [string] -and $_.Content.Replace('_','') -eq $name))
    })
    if ($items.Count -ne 1) { throw "Expected one $type '$name' in '$group', found $($items.Count)." }
    $items[0]
}
function Button($root,$group,$name) { Control $root $group Button $name }
function Click($control)
{
    if (!$control.IsEnabled) { throw "Disabled control: $control" }
    $flags = [Reflection.BindingFlags]'Instance,NonPublic'
    $null = $control.GetType().GetMethod('OnClick',$flags).Invoke($control,@())
    Pump
}
function Pick($root,$name,$value)
{
    $box = Control $root '' ComboBox $name
    if ($box.IsEditable) { $box.Text = $value; return }
    if (!$box.Items.Contains($value)) { throw "Missing choice '$value' for $name." }
    $box.SelectedItem = $value
}
function Close-TestWindow($window)
{
    # A failed workflow can leave a dirty test document that would otherwise prompt during teardown.
    $dirty = $window.GetType().GetField('dirty',[Reflection.BindingFlags]'Instance,NonPublic')
    if ($dirty) { $dirty.SetValue($window,$false) }
    $window.Close()
}
function Modal($open,$modalFill,[string]$accept='OK')
{
    $previous = @([Windows.Application]::Current.Windows)
    $state = @{ Ran=$false; Error=$null }
    $logPath = $trace
    $timer = [Windows.Threading.DispatcherTimer]::new()
    $timer.Interval = [timespan]::FromMilliseconds(40)
    $tick = {
        $form = [Windows.Application]::Current.Windows | Where-Object { $previous -notcontains $_ -and $_.IsVisible } |
            Select-Object -Last 1
        if (!$form) { return }
        $timer.Stop()
        $state.Ran = $true
        $form.Opacity = 0
        try
        {
            [IO.File]::AppendAllText($logPath, "OPEN $($form.Title)" + [Environment]::NewLine)
            if (!$form.Icon) { throw "Missing window icon on '$($form.Title)'." }
            & $modalFill $form
            Click (Button $form '' $accept)
        }
        catch { $state.Error = $_; $form.DialogResult = $false }
    }.GetNewClosure()
    $timer.add_Tick($tick)
    try { $timer.Start(); & $open } finally { $timer.Stop(); $timer.remove_Tick($tick) }
    if ($state.Error) { throw $state.Error }
    if (!$state.Ran) { throw 'The requested dialog did not open.' }
}
