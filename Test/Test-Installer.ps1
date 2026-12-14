param([string]$Build = (Join-Path $PSScriptRoot '..\Build\Output'))

$ErrorActionPreference = 'Stop'
$sourceRoot = Join-Path $PSScriptRoot '..\Source'
$version = ([xml](Get-Content -LiteralPath (Join-Path $sourceRoot 'Version.props') -Raw)).Project.PropertyGroup.Version
$name = "CertTailor-$version"
$setup = Join-Path $sourceRoot 'Installer'
$wixBin = & dotnet msbuild (Join-Path $setup 'CertTailor.Installer.wixproj') -nologo -getProperty:WixBinDir
if ($LASTEXITCODE) { throw 'Could not locate the installer build tools.' }
$wix = Join-Path $wixBin 'wix.dll'
$installer = New-Object -ComObject WindowsInstaller.Installer
$packages = @(Get-ChildItem -LiteralPath $Build -Filter "$name-*.msi" -File)
if ($packages.Count -ne 1 -or $packages[0].Name -ne "$name-x64.msi")
{ throw "Expected only $name-x64.msi for this version in $Build." }
$msi = $packages[0].FullName
if ($installer.SummaryInformation($msi,0).Property(7) -ne 'x64;1033')
{ throw "Incorrect MSI platform or language in $msi." }

# Ask Windows Installer to cost a fresh install and change the feature selection without installing anything.
$installer.UILevel = 2
$session = $installer.OpenPackage($msi,1)
foreach ($action in 'CostInitialize','FileCost','CostFinalize')
{
    if ($session.DoAction($action) -ne 1) { throw "MSI costing failed at $action." }
}
if ($session.FeatureRequestState('Complete') -ne 3 -or $session.FeatureRequestState('ExitModule') -notin -1,2)
{ throw 'The policy and tools must be local by default, with the exit module off.' }
foreach ($state in 3,2) # Local, then absent.
{
    $session.GetType().InvokeMember('FeatureRequestState','SetProperty',$null,$session,@('ExitModule',$state))
    if ($session.FeatureRequestState('ExitModule') -ne $state -or $session.FeatureRequestState('Complete') -ne 3)
    { throw 'Exit Module must be selectable independently of the policy and tools.' }
}

Add-Type -AssemblyName System.IO.Compression.FileSystem
$files = @{}
$payload = Join-Path $Build $name
$zip = (Get-Item -LiteralPath (Join-Path $Build "$name.zip")).FullName
$archive = [IO.Compression.ZipFile]::OpenRead($zip)
try
{
    foreach ($entry in $archive.Entries)
    {
        $path = Join-Path $payload $entry.FullName
        $stream = $entry.Open()
        try { $files[$entry.FullName] = (Get-FileHash -InputStream $stream).Hash }
        finally { $stream.Dispose() }
        if ((Get-FileHash -LiteralPath $path).Hash -ne $files[$entry.FullName])
        { throw "Portable file differs from archive: $path" }
    }
}
finally { $archive.Dispose() }

if (@(Get-ChildItem -LiteralPath $payload -File -Recurse).Count -ne $files.Count)
{ throw 'Portable directory does not match the archive.' }

# The installer adds the guide directly from Docs to the files shared with the portable kit.
$guide = 'Administration-Guide.pdf'
if ($files.ContainsKey($guide)) { throw 'The administration guide belongs only in the MSI.' }
$files[$guide] = (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot "..\Docs\$guide")).Hash
$count = $files.Count

# Any CPU assemblies are IL-only with a PE32 header and no 32-bit preference.
foreach ($file in 'CertTailor.dll','CertTailor.Editor.exe','CertTailor.Exit.dll')
{
    $bytes = [IO.File]::ReadAllBytes((Join-Path $payload $file))
    $kind = 0
    $machine = [Reflection.ImageFileMachine]::I386
    [Reflection.Assembly]::Load($bytes).ManifestModule.GetPEKind([ref]$kind, [ref]$machine)
    if ($kind -ne 'ILOnly' -or $machine -ne 'I386') { throw "$file must target Any CPU." }
}

$temp = [IO.Directory]::CreateDirectory((Join-Path $PSScriptRoot '..\Build\Temp')).FullName
$work = [IO.Directory]::CreateDirectory((Join-Path $temp ([IO.Path]::GetRandomFileName()))).FullName
try
{
    $source = Join-Path $work 'Package.wxs'
    & dotnet $wix msi decompile $msi -x $work -out $source
    if ($LASTEXITCODE) { throw "Could not extract $msi." }

    # Check actual cabinet contents and destination paths, including the exit action scripts.
    $package = [xml](Get-Content -LiteralPath $source -Raw)
    $productVersion = if (([version]$version).Build -lt 0) { "$version.0" } else { $version }
    if (([version]$package.Wix.Package.Version).ToString(3) -ne $productVersion)
    { throw "Incorrect package version in $msi." }

    # Check the feature boundaries, including the examples available on workstations.
    $exitFeature = $package.Wix.Package.Feature.Feature
    $optional = 'CertTailor.Exit.dll','Invoke-CertTailorExit.ps1','Register-CertTailorExit.ps1'
    if ($exitFeature.Id -ne 'ExitModule' -or $exitFeature.ComponentRef.Count -ne $optional.Count)
    { throw 'Expected an optional exit module in the MSI feature tree.' }

    # The privileged registration payload must match the exact signed files in the tools cabinet.
    $action = [Reflection.Assembly]::Load([IO.File]::ReadAllBytes((Join-Path $work 'Binary\ModuleSetup')))
    foreach ($file in @('CertTailor.dll','CertTailor.Editor.exe','CertTailor.Editor.exe.config',
        'Registration.ps1','OperationLog.ps1','Register-CertTailor.ps1',
        'Scripts/Write-CertificateEvent.ps1') + $optional)
    {
        $stream = $action.GetManifestResourceStream([IO.Path]::GetFileName($file))
        if (!$stream) { throw "Missing module setup resource: $file" }
        try { $hash = (Get-FileHash -InputStream $stream).Hash }
        finally { $stream.Dispose() }
        if ($hash -ne $files[$file]) { throw "MSI module setup contains a different copy of $file." }
    }

    foreach ($file in $package.SelectNodes("//*[local-name()='File']"))
    {
        $path = $file.GetAttribute('Name')
        $dir = $file.ParentNode.ParentNode
        while ($dir.LocalName -eq 'Directory' -and $dir.Id -ne 'ToolsFolder')
        {
            $path = $dir.GetAttribute('Name') + '/' + $path
            $dir = $dir.ParentNode
        }
        if (($path -in $optional) -ne ($file.ParentNode.Id -in $exitFeature.ComponentRef.Id))
        { throw "File installed under the wrong feature: $path" }
        $hash = (Get-FileHash -LiteralPath (Join-Path $work "File\$($file.Id)")).Hash
        if ($dir.Id -ne 'ToolsFolder' -or $hash -ne $files[$path]) { throw "Unexpected MSI file: $path" }
        $files.Remove($path)
    }
    if ($files.Count) { throw "Missing MSI files: $($files.Keys -join ', ')" }

    foreach ($image in 'Dialog','Banner')
    {
        $expected = (Get-FileHash -LiteralPath (Join-Path $setup "Installer$image.bmp")).Hash
        $actual = (Get-FileHash -LiteralPath (Join-Path $work "Binary\WixUI_Bmp_$image")).Hash
        if ($actual -ne $expected) { throw "Incorrect wizard artwork: $image" }
    }
    Write-Output "Verified x64 MSI features, Any CPU assemblies, $count files, module setup and wizard images."
}
finally
{
    if ([IO.Path]::GetDirectoryName($work) -ne $temp) { throw 'Invalid installer test directory.' }
    Remove-Item -LiteralPath $work -Recurse -Force
}
