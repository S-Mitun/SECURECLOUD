# SecureCloud - one-click local launcher (PowerShell)
# Builds the web app if needed, starts the server on http://127.0.0.1:8000,
# waits until it is healthy, and opens the browser.
# Demo accounts are created by the app itself (see README); nothing is reset.

$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot

Write-Host "=== SecureCloud ===" -ForegroundColor Cyan

try { $pyVer = python --version 2>&1; Write-Host "[1/4] Python: $pyVer" -ForegroundColor Green }
catch { Write-Host "[ERROR] Python 3.11+ was not found in PATH." -ForegroundColor Red; exit 1 }

if (-not (Test-Path "frontend\dist\index.html")) {
    Write-Host "[2/4] Building the web app (first run only)..." -ForegroundColor Yellow
    try { npm --version | Out-Null } catch { Write-Host "[ERROR] Node.js 20+ is required to build the web app." -ForegroundColor Red; exit 1 }
    npm --prefix frontend ci
    npm --prefix frontend run build
} else {
    Write-Host "[2/4] Web app already built (delete frontend\dist to rebuild)." -ForegroundColor Green
}

Write-Host "[3/4] Starting the server on http://127.0.0.1:8000 ..." -ForegroundColor Yellow
$server = Start-Process -FilePath "python" -ArgumentList "backend/run.py" -PassThru
$server.Id | Out-File -FilePath ".securecloud_backend.pid" -Force

Write-Host "[4/4] Waiting for the server to become healthy..." -ForegroundColor Yellow
$healthy = $false
for ($i = 1; $i -le 60; $i++) {
    Start-Sleep -Seconds 1
    try {
        $res = Invoke-RestMethod -Uri "http://127.0.0.1:8000/health" -TimeoutSec 2
        if ($res.status -eq "ok") { $healthy = $true; break }
    } catch {}
}

if ($healthy) { Write-Host "SecureCloud is running: http://127.0.0.1:8000" -ForegroundColor Green }
else { Write-Host "The server did not report healthy within 60 s; opening the browser anyway." -ForegroundColor DarkYellow }

Write-Host "  API docs : http://127.0.0.1:8000/docs"
Write-Host "  Health   : http://127.0.0.1:8000/health"
Write-Host "  Stop     : run stop_securecloud.bat"
Start-Process "http://127.0.0.1:8000"
