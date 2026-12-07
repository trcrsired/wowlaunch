param(
    [ValidateSet('start', 'stop', 'restart', 'status')]
    [string]$Action = 'status',
    [int]$Port = 8790
)

$ErrorActionPreference = 'Stop'

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$run = Join-Path $here 'run'
New-Item -ItemType Directory -Force -Path $run | Out-Null

$pidFile = Join-Path $run 'server.pid'
$logFile = Join-Path $run 'server.log'
$errFile = Join-Path $run 'server.err.log'
$server = Join-Path $here 'bridge_server.py'
$healthUrl = "http://127.0.0.1:$Port/health"

function Get-ServerPid {
    if (-not (Test-Path $pidFile)) { return $null }
    $raw = (Get-Content $pidFile -ErrorAction SilentlyContinue | Select-Object -First 1)
    if (-not $raw) { return $null }
    $candidate = 0
    if (-not [int]::TryParse($raw, [ref]$candidate)) { return $null }
    if (Get-Process -Id $candidate -ErrorAction SilentlyContinue) { return $candidate }
    return $null
}

function Get-Key {
    $path = Join-Path $run 'bridge.key'
    if (Test-Path $path) { return (Get-Content $path -Raw).Trim() }
    return ''
}

function Get-Health {
    $key = Get-Key
    if (-not $key) { return $null }
    try {
        Invoke-RestMethod $healthUrl -Headers @{ 'X-Bridge-Key' = $key } -TimeoutSec 3
    } catch {
        $null
    }
}

function Wait-Health {
    for ($i = 0; $i -lt 60; $i++) {
        Start-Sleep -Milliseconds 250
        $result = Get-Health
        if ($result) { return $result }
    }
    return $null
}

switch ($Action) {
    'start' {
        $existing = Get-ServerPid
        if ($existing) {
            "bridge already running (pid $existing)"
            break
        }
        $python = (Get-Command python -ErrorAction Stop).Source
        $process = Start-Process -FilePath $python `
            -ArgumentList @('-u', $server, '--port', "$Port") `
            -WindowStyle Hidden -PassThru `
            -RedirectStandardOutput $logFile -RedirectStandardError $errFile
        Set-Content -Path $pidFile -Value $process.Id
        $result = Wait-Health
        if ($result) {
            "bridge started (pid $($process.Id)) on $healthUrl for $($result.dir)"
        } else {
            "bridge failed to start; see $errFile"
            exit 1
        }
    }
    'stop' {
        $existing = Get-ServerPid
        if (-not $existing) {
            'bridge is not running'
            break
        }
        Stop-Process -Id $existing -Force
        Remove-Item $pidFile -Force -ErrorAction SilentlyContinue
        "bridge stopped (pid $existing)"
    }
    'restart' {
        & $PSCommandPath stop
        Start-Sleep -Milliseconds 500
        & $PSCommandPath start
    }
    'status' {
        $existing = Get-ServerPid
        $result = Get-Health
        if ($result) {
            "bridge running (pid $existing) on $healthUrl"
            "  dir      $($result.dir)"
            "  session  $($result.session) (busy=$($result.busy))"
            "  opencode $($result.opencode.version) $($result.opencode.url)"
            "  key      $($result.key_fingerprint)"
        } elseif ($existing) {
            "bridge process $existing is up but not answering on $healthUrl"
            exit 1
        } else {
            'bridge is not running'
            exit 1
        }
    }
}
