param(
    [string]$CertificateThumbprint,
    [string]$Configuration,
    [string]$MakeNsis,
    [string]$TimestampUrl,
    [switch]$Release,
    [string]$SignTool,
    [ValidateSet('x64', 'x86')]
    [string]$Architecture = 'x64'
)
$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$outputDirectory = Join-Path $projectRoot 'dist'
New-Item -ItemType Directory -Path $outputDirectory -Force | Out-Null
$deployment = $null
if ($Configuration) {
    $Configuration = (Resolve-Path -LiteralPath $Configuration).Path
    $deployment = Get-Content -Raw -LiteralPath $Configuration -Encoding UTF8 | ConvertFrom-Json
}
$defines = @()
$timestamp = @()
if ($Release) {
    if (-not $CertificateThumbprint -or $TimestampUrl -notmatch '^https://[A-Za-z0-9./_:-]+$') {
        throw 'Release builds require a trusted signer and HTTPS timestamp URL.'
    }
    $timestamp = @('/tr', $TimestampUrl, '/td', 'SHA256')
    $defines += '/DRELEASE_BUILD'
}
$defines += '/DTIMESTAMP_OPTIONS=' + ($timestamp -join ' ')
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
$publisherFile = Join-Path $projectRoot 'packaging/publisher.pem'
$publisher = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($publisherFile)
if ($CertificateThumbprint) {
    if ($CertificateThumbprint -notmatch '^[0-9A-Fa-f]{40}$') { throw 'Invalid certificate thumbprint.' }
    $certificate = Get-Item -LiteralPath "Cert:\CurrentUser\My\$CertificateThumbprint"
} else {
    $certificate = Get-ChildItem Cert:\CurrentUser\My |
        Where-Object { $_.HasPrivateKey -and $_.GetPublicKeyString() -eq $publisher.GetPublicKeyString() } |
        Sort-Object NotAfter -Descending | Select-Object -First 1
}
if (-not $certificate -or -not $certificate.HasPrivateKey -or $certificate.NotAfter -lt (Get-Date)) {
    throw 'Restore the fixed publisher in the Windows certificate store or build on the authorized signing Mac.'
}
if ($certificate.GetPublicKeyString() -ne $publisher.GetPublicKeyString()) {
    throw 'The signing identity does not match the pinned publisher public key.'
}
Push-Location $projectRoot
$previousProfile = $env:DPA_NATIVE_PROFILE
$previousService = $env:DPA_SYSTEM_SERVICE
try {
    $env:DPA_NATIVE_PROFILE = $null
    $env:DPA_SYSTEM_SERVICE = $null
    if (-not $Configuration -or $deployment.window) {
        $env:DPA_SYSTEM_SERVICE = 'window'
        $defines += @('/DNATIVE_MESSAGING', '/DVERIFY_WINDOW')
    } else {
        $defines += "/DCONFIG_FILE=$Configuration"
        if ($deployment.extensionIds) {
            $env:DPA_SYSTEM_SERVICE = 'extension'
            $defines += '/DNATIVE_MESSAGING'
            $bundle = Split-Path -Parent $Configuration
            if (Test-Path -LiteralPath (Join-Path $bundle 'extension.zip') -PathType Leaf) {
                $defines += "/DBROWSER_BUNDLE=$bundle"
            } elseif ($Release) {
                throw 'Generate the companion extension and native.json together with browser/build.py.'
            }
        }
    }
    $cpu = if ($Architecture -eq 'x86') { 'i686' } else { 'x86_64' }
    $target = "$cpu-win7-windows-msvc"
    & cargo +nightly build -Z build-std=std,panic_abort --locked --release --target $target
    if ($LASTEXITCODE -ne 0) { throw 'The Windows Rust build failed.' }
    $binary = Join-Path $projectRoot "target/$target/release/device-proof-agent.exe"
    if ($Configuration) {
        $check = Start-Process -FilePath $binary -ArgumentList "--config `"$Configuration`" --check-config" -Wait -PassThru
        if ($check.ExitCode -ne 0) { throw 'Configuration verification failed.' }
    }
    & $SignTool sign /fd SHA256 @timestamp /sha1 $certificate.Thumbprint /s My $binary
    if ($LASTEXITCODE -ne 0) { throw 'Executable signing failed.' }
    if ($Release) {
        & $SignTool verify /pa /all /tw $binary
        if ($LASTEXITCODE -ne 0) { throw 'Executable signature is not trusted.' }
    }
    $metadata = (& cargo metadata --no-deps --format-version 1 | ConvertFrom-Json)
    if ($LASTEXITCODE -ne 0) { throw 'Cannot read package metadata.' }
    $version = ($metadata.packages | Where-Object name -eq 'device-proof-agent').version
    $installer = Join-Path $outputDirectory "DeviceProofAgent-$version-windows-$Architecture.exe"
    & $MakeNsis @defines "/DAPP_VERSION=$version" "/DAPP_ARCH=$Architecture" "/DAGENT_BINARY=$binary" `
        "/DOUTPUT_FILE=$installer" "/DSIGNTOOL=$SignTool" "/DSIGNING_THUMBPRINT=$($certificate.Thumbprint)" `
        (Join-Path $PSScriptRoot 'installer.nsi')
    if ($LASTEXITCODE -ne 0) { throw 'NSIS packaging failed.' }
    & $SignTool sign /fd SHA256 @timestamp /sha1 $certificate.Thumbprint /s My $installer
    if ($LASTEXITCODE -ne 0) { throw 'Installer signing failed.' }
    if ($Release) {
        & $SignTool verify /pa /all /tw $installer
        if ($LASTEXITCODE -ne 0) { throw 'Installer signature is not trusted.' }
    }
    Export-Certificate -Cert $certificate -FilePath (Join-Path $outputDirectory 'DeviceProofAgent-Publisher.cer') | Out-Null
    ((Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash.ToLowerInvariant() + '  ' + (Split-Path -Leaf $installer)) |
        Set-Content -LiteralPath "$installer.sha256" -Encoding ASCII
    Write-Output $installer
} finally {
    $env:DPA_NATIVE_PROFILE = $previousProfile
    $env:DPA_SYSTEM_SERVICE = $previousService
    Pop-Location
}
