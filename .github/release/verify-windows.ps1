$ErrorActionPreference = 'Stop'
if ($env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows') {
  throw 'This installation test requires a disposable GitHub-hosted Windows runner'
}
$homeDir = Join-Path $env:ProgramFiles 'Device Proof Agent'
$agentPath = Join-Path $homeDir 'device-proof-agent.exe'
$logDir = Join-Path $homeDir 'Logs'
$installer = (Resolve-Path "verified/DeviceProofAgent-$env:VERSION-windows.exe").Path
if ((Get-FileHash $installer).Hash -ne $env:WINDOWS_SHA256) { throw 'Unexpected installer digest' }
if (Test-Path $homeDir) { throw 'Test requires a clean runner' }
function Invoke-TestProgram([string] $program, [string] $options) {
  $proc = Start-Process -FilePath $program -ArgumentList $options -PassThru -Wait
  if ($proc.ExitCode -ne 0) { throw "Process failed with exit code $($proc.ExitCode)" }
}
function Assert-Running {
  if ((Get-Service -Name DeviceProofAgent).Status -ne 'Running') { throw 'Service is not running' }
  Invoke-TestProgram $agentPath '--check-running'
  $config = Get-Content -LiteralPath (Join-Path $homeDir 'config.json') -Raw | ConvertFrom-Json
  if ($config.window.signedIntranet -ne $true) { throw 'Dynamic site checks not enabled' }
}
function Get-DiagnosticEntries {
  foreach ($file in (Get-ChildItem -LiteralPath $logDir -File -Filter 'agent-????-??-??.log')) {
    foreach ($line in (Get-Content -LiteralPath $file.FullName)) {
      if (!$line) { continue }
      $entry = $line | ConvertFrom-Json
      if ($entry.version -ne $env:VERSION -or $entry.platform -ne 'windows' -or $line.Contains('PRIVATE_TEST_MARKER')) { throw 'Unexpected diagnostic data' }
      if ($entry.PSObject.Properties.Name.Where({$_ -notin @('timestamp','version','platform','pid','operation','result','code','os_code','duration_ms')})) { throw 'Unexpected log fields' }
      "$($entry.operation)/$($entry.code)"
    }
  }
}
$stage = 'fresh setup'
try {
  Invoke-TestProgram $installer '/S'
  Assert-Running
  $stage = 'expiry and service restart'
  $expired = Join-Path $logDir ("agent-{0:yyyy-MM-dd}.log" -f (Get-Date).AddDays(-30))
  $kept = Join-Path $logDir ("agent-{0:yyyy-MM-dd}.log" -f (Get-Date).AddDays(-29))
  New-Item -ItemType File -Path $expired,$kept | Out-Null
  Restart-Service -Name DeviceProofAgent -ErrorAction Stop
  Assert-Running
  if ((Test-Path $expired) -or !(Test-Path $kept)) { throw 'Retention boundary failed' }
  $stage = 'upgrade'
  Invoke-TestProgram $installer '/S'
  Assert-Running
  $stage = 'privacy and log validation'
  $proc = Start-Process -FilePath $agentPath -ArgumentList '--config PRIVATE_TEST_MARKER.json --check-config' -PassThru -Wait
  if ($proc.ExitCode -eq 0) { throw 'Missing profile unexpectedly passed' }
  $events = @(Get-DiagnosticEntries)
  foreach ($required in @('install/started','install/service_registered','config.prepare/staged','service/window_running','service/stopped','health/completed','capabilities/completed','self_check/passed','config.open/not_found')) {
    if ($required -notin $events) { throw "Missing event $required" }
  }
  if (@($events | Where-Object {$_ -eq 'install/completed'}).Count -lt 2) { throw 'Same-day append failed' }
  $stage = 'uninstall'
  Invoke-TestProgram (Join-Path $homeDir 'Uninstall.exe') '/S'
  if (Get-Service -Name DeviceProofAgent -ErrorAction SilentlyContinue) { throw 'Service was retained' }
  if ('uninstall/started' -notin @(Get-DiagnosticEntries)) { throw 'Missing uninstall event' }
  Write-Output "Setup, service, overlay, retention, redaction and uninstall passed on $env:ImageOS"
} catch {
  $codes = @()
  if (Test-Path $logDir) {
    try { $codes = @(Get-DiagnosticEntries | Where-Object { $_ -match '^[a-z_.]+/[a-z_0-9]+$' } | Select-Object -Last 12) } catch {}
  }
  Write-Output "::error::Failed at $stage. Last status codes $($codes -join ', ')"
  throw
}
