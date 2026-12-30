param(
    [switch]$SkipPytest
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
Set-Location -LiteralPath $RepoRoot

$VenvPython = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$PythonExe = if (Test-Path -LiteralPath $VenvPython) { $VenvPython } else { (Get-Command python).Source }

& $PythonExe -m compileall -q packages tests
if ($LASTEXITCODE -ne 0) { throw "compileall failed" }

if (-not $SkipPytest) {
    & $PythonExe -m pytest -q
    if ($LASTEXITCODE -ne 0) { throw "pytest failed" }
}

& $PythonExe -c "import importlib.util; raise SystemExit(0 if importlib.util.find_spec('bandit') else 1)"
if ($LASTEXITCODE -eq 0) {
    & $PythonExe -m bandit -r packages -ll -ii -q
    if ($LASTEXITCODE -ne 0) { throw "bandit found Medium/High issues" }
}

& $PythonExe -m optimus_prime_cli --audit-containers | Out-Null
if ($LASTEXITCODE -ne 0) { throw "container audit failed" }

& $PythonExe -m optimus_prime_cli --sbom | Out-Null
if ($LASTEXITCODE -ne 0) { throw "sbom check failed" }

$StateFile = Join-Path $RepoRoot ".runtime\server.json"
if (Test-Path -LiteralPath $StateFile) {
    $State = Get-Content -LiteralPath $StateFile -Raw | ConvertFrom-Json
    $Port = [int]$State.port
    $LiveCheck = @"
import http.client, json, os, sys
port = int(sys.argv[1])
c1 = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
c1.request("POST", "/v1/status", body=b"{}", headers={"Content-Type": "application/json"})
r1 = c1.getresponse(); r1.read(); c1.close()
assert r1.status == 401, f"expected 401, got {r1.status}"
c2 = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
c2.request("GET", "/v1/status")
r2 = c2.getresponse(); r2.read(); c2.close()
assert r2.status == 405, f"expected 405, got {r2.status}"
msg = f"Live verify OK on 127.0.0.1:{port}: unauth={r1.status} get={r2.status}"
env_val = os.environ.get("OPTIMUS_PRIME_API_TOKEN", "")
if env_val:
    c3 = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    c3.request("POST", "/v1/status", body=b"{}", headers={"Authorization": "Bearer " + env_val, "Content-Type": "application/json"})
    r3 = c3.getresponse()
    body = json.loads(r3.read().decode("utf-8"))
    c3.close()
    assert r3.status == 200 and body.get("read_only") is True, f"expected 200, got {r3.status}"
    msg += f" auth={r3.status}"
print(msg)
"@
    $LiveOut = $LiveCheck | & $PythonExe - "$Port"
    if ($LASTEXITCODE -ne 0) { throw "live loopback server verification failed" }
    Write-Output $LiveOut
}

Write-Output "Verification OK."
