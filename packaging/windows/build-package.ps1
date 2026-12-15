param(
    [string]$CertificateThumbprint,
    [string]$Configuration,
    [string]$MakeNsis,
    [string]$SignTool
)
$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$outputDirectory = Join-Path $projectRoot 'dist'
New-Item -ItemType Directory -Path $outputDirectory -Force | Out-Null
if (-not $Configuration) {
    $Configuration = Join-Path $projectRoot 'packaging/config.example.json'
}
$Configuration = (Resolve-Path -LiteralPath $Configuration).Path
if (-not $MakeNsis) {
    $MakeNsis = (Get-Command makensis.exe -ErrorAction SilentlyContinue).Source
    if (-not $MakeNsis) { $MakeNsis = Join-Path ${env:ProgramFiles(x86)} 'NSIS/makensis.exe' }
}
if (-not (Test-Path -LiteralPath $MakeNsis -PathType Leaf)) { throw 'Install NSIS 3 before building the EXE package.' }
if (-not $SignTool) {
    $sdkDirectory = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits/10/bin'
    $SignTool = Get-ChildItem -LiteralPath $sdkDirectory -Directory | Sort-Object Name -Descending |
        ForEach-Object { Join-Path $_.FullName 'x64/signtool.exe' } |
        Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
}
if (-not $SignTool) { throw 'Install the Windows SDK signing tools before building the package.' }
if ($CertificateThumbprint) {
    if ($CertificateThumbprint -notmatch '^[0-9A-Fa-f]{40}$') { throw 'Invalid certificate thumbprint.' }
    $certificate = Get-Item -LiteralPath "Cert:\CurrentUser\My\$CertificateThumbprint"
} else {
    $certificate = Get-ChildItem Cert:\CurrentUser\My |
        Where-Object { $_.Subject -eq 'CN=Device Proof Agent Self-Signed' -and $_.HasPrivateKey -and $_.NotAfter -gt (Get-Date).AddDays(30) } |
        Sort-Object NotAfter -Descending | Select-Object -First 1
    if (-not $certificate) {
        $certificate = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Device Proof Agent Self-Signed' `
            -CertStoreLocation 'Cert:\CurrentUser\My' -KeyAlgorithm RSA -KeyLength 3072 `
            -KeyExportPolicy NonExportable -NotAfter (Get-Date).AddYears(5)
    }
}
if (-not $certificate.HasPrivateKey) { throw 'The signing identity must contain its private key in the Windows certificate store.' }
Push-Location $projectRoot
try {
    & cargo build --locked --release --target x86_64-pc-windows-msvc
    if ($LASTEXITCODE -ne 0) { throw 'The Windows Rust build failed.' }
    $binary = Join-Path $projectRoot 'target/x86_64-pc-windows-msvc/release/device-proof-agent.exe'
    & $SignTool sign /fd SHA256 /sha1 $certificate.Thumbprint /s My $binary
    if ($LASTEXITCODE -ne 0) { throw 'Executable signing failed.' }
    $metadata = (& cargo metadata --no-deps --format-version 1 | ConvertFrom-Json)
    if ($LASTEXITCODE -ne 0) { throw 'Cannot read package metadata.' }
    $version = ($metadata.packages | Where-Object name -eq 'device-proof-agent').version
    $installer = Join-Path $outputDirectory "DeviceProofAgent-$version-windows-x64.exe"
    & $MakeNsis "/DAPP_VERSION=$version" "/DAGENT_BINARY=$binary" "/DCONFIG_FILE=$Configuration" `
        "/DOUTPUT_FILE=$installer" "/DSIGNTOOL=$SignTool" "/DSIGNING_THUMBPRINT=$($certificate.Thumbprint)" `
        (Join-Path $PSScriptRoot 'installer.nsi')
    if ($LASTEXITCODE -ne 0) { throw 'NSIS packaging failed.' }
    & $SignTool sign /fd SHA256 /sha1 $certificate.Thumbprint /s My $installer
    if ($LASTEXITCODE -ne 0) { throw 'Installer signing failed.' }
    Export-Certificate -Cert $certificate -FilePath (Join-Path $outputDirectory 'DeviceProofAgent-Publisher.cer') | Out-Null
    ((Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash.ToLowerInvariant() + '  ' + (Split-Path -Leaf $installer)) |
        Set-Content -LiteralPath "$installer.sha256" -Encoding ASCII
    Write-Output $installer
} finally {
    Pop-Location
}
