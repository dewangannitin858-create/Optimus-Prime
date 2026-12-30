param(
    [int]$Port = 0,
    [string]$PolicyPath = "policies/security-limits.toml",
    [switch]$UseExistingPython
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location -LiteralPath $RepoRoot

$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
if ((Test-Path -LiteralPath $VenvPython) -and -not $UseExistingPython) {
    $PythonExe = $VenvPython
} else {
    $cmd = Get-Command python -ErrorAction SilentlyContinue
    if (-not $cmd) {
        throw "Python 3.12+ not found on PATH."
    }
    $PythonExe = $cmd.Source
}

$VersionCheck = & $PythonExe -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)"
if ($LASTEXITCODE -ne 0) {
    throw "Python 3.12 or newer is required."
}

$ResolvedPolicy = Join-Path $RepoRoot $PolicyPath
if (-not (Test-Path -LiteralPath $ResolvedPolicy)) {
    throw "Policy file not found: $PolicyPath"
}

& $PythonExe -c "import sys; from optimus_prime_doctor import load_security_policy; p = load_security_policy(sys.argv[1]); print('Policy OK: max_concurrent=' + str(p.max_concurrent_requests))" $ResolvedPolicy
if ($LASTEXITCODE -ne 0) {
    throw "Policy validation failed."
}

& $PythonExe -m optimus_prime_cli --audit-containers | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "Static container audit failed."
}

& $PythonExe -m optimus_prime_cli --sbom | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "Local SBOM generation failed."
}

$RuntimeDir = Join-Path $RepoRoot ".runtime"
$StateFile = Join-Path $RuntimeDir "server.json"
if (Test-Path -LiteralPath $StateFile) {
    throw "Existing runtime state found at .runtime/server.json. Run scripts\stop.ps1 first."
}

if ($Port -eq 0) {
    $Listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $Listener.Start()
    $Port = ([System.Net.IPEndPoint]$Listener.LocalEndpoint).Port
    $Listener.Stop()
} elseif ($Port -lt 1024 -or $Port -gt 65535) {
    throw "Port must be 0 (ephemeral) or between 1024 and 65535."
}

$GeneratedToken = $false
if ([string]::IsNullOrWhiteSpace($env:OPTIMUS_PRIME_API_TOKEN)) {
    $Bytes = New-Object byte[] 36
    $Rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $Rng.GetBytes($Bytes)
    } finally {
        $Rng.Dispose()
    }
    $GeneratedValue = [Convert]::ToBase64String($Bytes).TrimEnd("=").Replace("+", "-").Replace("/", "_")
    $env:OPTIMUS_PRIME_API_TOKEN = $GeneratedValue
    $GeneratedToken = $true
}
$ProbeAuth = $env:OPTIMUS_PRIME_API_TOKEN

New-Item -ItemType Directory -Force -Path $RuntimeDir | Out-Null

$Launcher = Join-Path $RepoRoot "scripts\serve_loopback.py"
$Proc = Start-Process -FilePath $PythonExe -ArgumentList @("`"$Launcher`"", "$Port", "`"$ResolvedPolicy`"") -PassThru -WindowStyle Hidden -WorkingDirectory $RepoRoot

if ($GeneratedToken) {
    Remove-Item Env:OPTIMUS_PRIME_API_TOKEN -ErrorAction SilentlyContinue
}

$Ready = $false
for ($i = 0; $i -lt 30; $i++) {
    if ($Proc.HasExited) {
        throw "Optimus-Prime server exited unexpectedly (code $($Proc.ExitCode))."
    }
    try {
        $Client = [System.Net.Sockets.TcpClient]::new()
        $Client.Connect([System.Net.IPAddress]::Loopback, $Port)
        $Client.Close()
        $Ready = $true
        break
    } catch {
        Start-Sleep -Milliseconds 100
    }
}

if (-not $Ready) {
    if (-not $Proc.HasExited) {
        Stop-Process -Id $Proc.Id -Force -ErrorAction SilentlyContinue
    }
    throw "Server did not begin listening on 127.0.0.1:$Port."
}

$SmokeCode = @"
import http.client, json, os, sys
port = int(sys.argv[1])
auth_hdr = os.environ.pop("OPTIMUS_PRIME_PROBE_TOKEN", "")
c1 = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
c1.request("POST", "/v1/status", body=b"{}", headers={"Content-Type": "application/json"})
r1 = c1.getresponse()
r1.read()
c1.close()
c2 = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
c2.request("POST", "/v1/status", body=b"{}", headers={"Authorization": "Bearer " + auth_hdr, "Content-Type": "application/json"})
r2 = c2.getresponse()
body = json.loads(r2.read().decode("utf-8"))
c2.close()
assert r1.status == 401, f"expected 401, got {r1.status}"
assert r2.status == 200 and body.get("read_only") is True, f"expected 200 read_only, got {r2.status} {body}"
print(f"Smoke OK: unauth={r1.status} auth={r2.status} read_only={body.get('read_only')}")
"@

$env:OPTIMUS_PRIME_PROBE_TOKEN = $ProbeAuth
try {
    $SmokeResult = $SmokeCode | & $PythonExe - "$Port"
    $SmokeExit = $LASTEXITCODE
} finally {
    Remove-Item Env:OPTIMUS_PRIME_PROBE_TOKEN -ErrorAction SilentlyContinue
    $ProbeAuth = $null
}

if ($SmokeExit -ne 0) {
    if (-not $Proc.HasExited) {
        Stop-Process -Id $Proc.Id -Force -ErrorAction SilentlyContinue
    }
    throw "Live loopback smoke check failed."
}

$State = [ordered]@{
    pid        = $Proc.Id
    host       = "127.0.0.1"
    port       = $Port
    started_at = (Get-Date).ToUniversalTime().ToString("o")
}
$State | ConvertTo-Json | Set-Content -LiteralPath $StateFile -Encoding UTF8

Write-Output $SmokeResult
Write-Output "Status: RUNNING on http://127.0.0.1:$Port (PID $($Proc.Id))"
Write-Output "State:  .runtime/server.json (no bearer token stored on disk)"
