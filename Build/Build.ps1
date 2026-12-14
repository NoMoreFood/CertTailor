#requires -Version 5.1
param(
    [switch]$Installer,
    [switch]$Verify,
    [switch]$SkipSigning,
    [string]$OutputDirectory = (Join-Path $PSScriptRoot 'Output'),
    [ValidatePattern('^https?://[^\s"<>]+$')][string]$TimestampUrl = 'http://timestamp.digicert.com'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$source = Join-Path $root 'Source'
$temp = [IO.Directory]::CreateDirectory((Join-Path $PSScriptRoot 'Temp')).FullName
$output = [IO.Path]::GetFullPath($OutputDirectory).TrimEnd('\')
if (!$output.StartsWith($PSScriptRoot + '\', [StringComparison]::OrdinalIgnoreCase))
{ throw 'Package output must stay under Build.' }
$null = [IO.Directory]::CreateDirectory($output)
$bin = Join-Path $temp 'bin\Release'
$version = ([xml](Get-Content -LiteralPath (Join-Path $source 'Version.props') -Raw)).Project.PropertyGroup.Version
if ($version -notmatch '^\d+\.\d+(\.\d+)?$') { throw 'Expected a two- or three-part release version.' }
$fileVersion = if (([version]$version).Build -lt 0) { "$version.0.0" } else { "$version.0" }
$name = "CertTailor-$version"
. (Join-Path $source 'Shared\Registration.ps1')

function Invoke-Tool([string]$Path, [string[]]$Arguments)
{
    & $Path @Arguments
    if ($LASTEXITCODE) { throw "$Path failed with exit code $LASTEXITCODE." }
}

function Invoke-Build([string]$Project, [string[]]$Properties)
{
    $arguments = @($Project, '-restore', '-p:Configuration=Release', '-warnAsError', '-nologo', '-v:minimal')
    if ($msbuild) { Invoke-Tool $msbuild.Source ($arguments + $Properties) }
    else { Invoke-Tool 'dotnet.exe' (@('msbuild') + $arguments + $Properties) }
}

$msbuild = Get-Command msbuild.exe -ErrorAction SilentlyContinue
$powerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$test = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File')
$files = 'CertTailor.dll', 'CertTailor.Editor.exe', 'CertTailor.Editor.exe.config',
    'Rules.example.xml', 'Rules.xsd', 'OperationLog.ps1', 'Registration.ps1', 'Register-CertTailor.ps1',
    'CertTailor.Exit.dll', 'Register-CertTailorExit.ps1', 'Invoke-CertTailorExit.ps1',
    'ExitRules.example.xml', 'Scripts\Write-CertificateEvent.ps1'
$packages = @("$name.zip")
$stage = Join-Path $temp ([guid]::NewGuid().ToString('N'))
$payload = Join-Path $stage $name
$destination = Join-Path $output $name
$previous = Join-Path $stage 'Previous'
$published = [Collections.Generic.List[string]]::new()
$cleanup = $true
$signer = $null
$lock = [IO.File]::Open((Join-Path $temp 'Publication.lock'),'OpenOrCreate','Write','None')
try
{
    # Stage only shipping files. Signing must leave the compiler outputs and source scripts unchanged.
    $null = [IO.Directory]::CreateDirectory((Join-Path $payload 'Scripts'))
    if (!$SkipSigning) { . (Join-Path $PSScriptRoot 'Sign.ps1') }
    Invoke-Build (Join-Path $PSScriptRoot 'CertTailor.sln') @('-p:Platform=Any CPU')
    foreach ($file in $files)
    {
        [IO.File]::Copy((Join-Path $bin $file), (Join-Path $payload $file))
    }
    $editor = Get-Item -LiteralPath (Join-Path $payload 'CertTailor.Editor.exe')
    if ($editor.VersionInfo.FileVersion -ne $fileVersion) { throw 'The editor version does not match the package.' }
    if (!$SkipSigning)
    {
        $code = $files -match '\.(dll|exe|ps1)$' | ForEach-Object { Join-Path $payload $_ }
        Set-PackageSignature $code
    }

    # Use the same Any CPU payload for the portable archive and the x64 installer.
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::Open((Join-Path $stage "$name.zip"), 'Create')
    try
    {
        foreach ($file in $files)
        {
            $null = [IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, (Join-Path $payload $file),
                $file.Replace('\','/'))
        }
    }
    finally { $zip.Dispose() }
    if ($Installer)
    {
        $action = Join-Path $source 'Installer\ModuleSetup.csproj'
        Invoke-Build $action @("-p:PayloadPath=$payload", "-p:OutputPath=$stage/action/")
        if (!$SkipSigning) { Set-PackageSignature (Join-Path $stage 'action\ModuleSetup.exe') }
        $setup = Join-Path $source 'Installer\CertTailor.Installer.wixproj'
        $msi = "$name-x64.msi"
        Invoke-Build $setup @("-p:PayloadPath=$payload", "-p:OutputPath=$stage/",
            "-p:BaseIntermediateOutputPath=$stage/obj/")
        [IO.File]::Move((Join-Path $stage "en-US\$msi"), (Join-Path $stage $msi))
        if (!$SkipSigning) { Set-PackageSignature (Join-Path $stage $msi) }
        $packages += $msi
    }

    # Bind the final package bytes, including the installer signature, to one signed SHA-256 catalog.
    $catalog = "$name.cat"
    if (!$SkipSigning)
    {
        $catalogPath = Join-Path $stage $catalog
        $paths = @($packages | ForEach-Object { Join-Path $stage $_ })
        $null = New-FileCatalog -CatalogFilePath $catalogPath -Path $paths -CatalogVersion 2 -Confirm:$false
        Set-PackageSignature $catalogPath
        if ((Test-FileCatalog -CatalogFilePath $catalogPath -Path $paths) -ne 'Valid')
        { throw 'Package hashes do not match the signed release catalog.' }
        $packages += $catalog
    }

    # Run the checks out of process so the CLR releases the staged assemblies before publication.
    if ($Verify)
    {
        Invoke-Tool $powerShell ($test + @("$root\Test\Test-RuleSelection.ps1", "$payload\CertTailor.dll"))
        Invoke-Tool $powerShell ($test + @("$root\Test\Test-Preview.ps1", $payload))
        if ($Installer) { Invoke-Tool $powerShell ($test + @("$root\Test\Test-Installer.ps1", $stage)) }
    }

    # Keep the complete previous distribution if any replacement fails.
    try
    {
        if ([IO.Directory]::Exists($destination) -and
            ([IO.File]::GetAttributes($destination) -band [IO.FileAttributes]::ReparsePoint))
        { throw "Linked package directory: $destination" }
        Publish-StagedFiles $stage $output $packages $published
        if ([IO.Directory]::Exists($destination)) { [IO.Directory]::Move($destination, $previous) }
        [IO.Directory]::Move($payload, $destination)
    }
    catch
    {
        $failures = @(Restore-StagedFiles $stage $output $published)
        if ([IO.Directory]::Exists($previous))
        {
            try { [IO.Directory]::Move($previous, $destination) }
            catch { $failures += $_.Exception.Message }
        }
        if ($failures.Count)
        {
            $cleanup = $false
            throw "Package publication failed: $($_.Exception.Message) Recovery files: $stage. $($failures -join ' ')"
        }
        throw
    }

    # Remove obsolete artifacts for this version only after successful publication.
    if ($SkipSigning) { [IO.File]::Delete((Join-Path $output $catalog)) }
    if ($Installer)
    {
        [IO.File]::Delete((Join-Path $output "$name-x86.msi"))
        [IO.File]::Delete((Join-Path $output "$name-arm64.msi"))
    }
    Write-Output "Packaged $(if ($SkipSigning) { 'unsigned' } else { 'signed' }) files in $destination"
    foreach ($package in $packages) { Write-Output (Join-Path $output $package) }
}
finally
{
    $lock.Dispose()
    if ($signer) { $signer.Dispose() }
    if ([IO.Path]::GetDirectoryName($stage) -ne $temp) { throw 'Invalid build staging directory.' }
    if ($cleanup -and [IO.Directory]::Exists($stage)) { Remove-Item -LiteralPath $stage -Recurse -Force }
}
