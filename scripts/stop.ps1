Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$RuntimeDir = Join-Path $RepoRoot ".runtime"
$StateFile = Join-Path $RuntimeDir "server.json"

if (-not (Test-Path -LiteralPath $StateFile)) {
    Write-Output "Status: STOPPED (no .runtime/server.json found)"
    exit 0
}

$State = Get-Content -LiteralPath $StateFile -Raw | ConvertFrom-Json
$TargetPid = [int]$State.pid
$Port = [int]$State.port

$Proc = Get-Process -Id $TargetPid -ErrorAction SilentlyContinue
if ($null -ne $Proc) {
    $ProcName = $Proc.ProcessName.ToLowerInvariant()
    if ($ProcName -notin @("python", "python3", "pythonw")) {
        throw "Refusing to stop unexpected process name '$($Proc.ProcessName)' for PID $TargetPid."
    }
    Stop-Process -Id $TargetPid -Force
    Wait-Process -Id $TargetPid -Timeout 5 -ErrorAction SilentlyContinue
}

$StillListening = $false
for ($i = 0; $i -lt 10; $i++) {
    $Client = [System.Net.Sockets.TcpClient]::new()
    try {
        $Client.Connect([System.Net.IPAddress]::Loopback, $Port)
        $StillListening = $true
        $Client.Close()
        Start-Sleep -Milliseconds 100
    } catch {
        $StillListening = $false
        $Client.Close()
        break
    }
}

if ($StillListening) {
    throw "Port 127.0.0.1:$Port is still accepting connections after stopping PID $TargetPid."
}

Remove-Item -LiteralPath $StateFile -Force
$Remaining = @(Get-ChildItem -LiteralPath $RuntimeDir -Force -ErrorAction SilentlyContinue)
if ($Remaining.Count -eq 0) {
    Remove-Item -LiteralPath $RuntimeDir -Force
}

Write-Output "Status: STOPPED (PID $TargetPid terminated, 127.0.0.1:$Port closed, .runtime cleaned)"
