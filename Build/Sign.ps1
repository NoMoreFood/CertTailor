# Use the newest Windows SDK for the host architecture.
$sdk = Get-ItemPropertyValue 'HKLM:\SOFTWARE\Microsoft\Windows Kits\Installed Roots' -Name KitsRoot10
$architecture = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
if ($architecture -eq 'AMD64') { $architecture = 'x64' }
$signTool = Get-ChildItem -LiteralPath (Join-Path $sdk 'bin') -Directory |
    Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } |
    Sort-Object { [version]$_.Name } -Descending |
    ForEach-Object { Join-Path $_.FullName "$architecture\signtool.exe" } |
    Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
if (!$signTool) { throw 'Install Windows SDK signing tools or use -SkipSigning.' }

# Use one trusted signer for the entire release, preferring the current user.
foreach ($store in 'CurrentUser','LocalMachine')
{
    $signer = Get-ChildItem -LiteralPath "Cert:\$store\My" -CodeSigningCert |
        Where-Object { $_.HasPrivateKey -and $_.GetKeyAlgorithm() -eq '1.2.840.113549.1.1.1' -and $_.Verify() } |
        Sort-Object NotAfter -Descending | Select-Object -First 1
    if ($signer) { break }
}
if (!$signer) { throw 'A trusted RSA code-signing certificate is required. Use -SkipSigning for an unsigned build.' }
if (!('SigningKey' -as [type])) { Add-Type -Path (Join-Path $PSScriptRoot 'SigningKey.cs') }
$publicCertificate = Join-Path $stage 'Signer.cer'
[IO.File]::WriteAllBytes($publicCertificate, $signer.RawData)

function Set-PackageSignature([string[]]$Paths)
{
    # SignTool handles Authenticode formatting. Only the silent key operation can access the private key.
    Invoke-Tool $signTool (@('sign', '/q', '/dg', $stage, '/f', $publicCertificate, '/fd', 'SHA256',
        '/d', 'CertTailor', '/du', 'https://github.com/NoMoreFood/CertTailor') + $Paths)
    foreach ($path in $Paths)
    {
        $digest = Join-Path $stage ([IO.Path]::GetFileName($path) + '.dig')
        $hash = [Convert]::FromBase64String([IO.File]::ReadAllText($digest))
        try { $signature = [SigningKey]::Sign($signer, $hash) }
        catch { throw "Unattended signing failed. Use -SkipSigning for an unsigned build. $($_.Exception.Message)" }
        [IO.File]::WriteAllText("$digest.signed", [Convert]::ToBase64String($signature))
    }
    Invoke-Tool $signTool (@('sign', '/q', '/di', $stage) + $Paths)
    Invoke-Tool $signTool (@('timestamp', '/q', '/tr', $TimestampUrl, '/td', 'SHA256') + $Paths)
    Invoke-Tool $signTool (@('verify', '/q', '/pa', '/all', '/tw') + $Paths)
}
