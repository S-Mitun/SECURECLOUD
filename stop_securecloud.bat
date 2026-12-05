@echo off
setlocal enabledelayedexpansion
:: SecureCloud - stops the local server started by start_securecloud.bat / .ps1
cd /d "%~dp0"

if exist ".securecloud_backend.pid" (
    set /p BACKEND_PID=<.securecloud_backend.pid
    if defined BACKEND_PID (
        echo Stopping SecureCloud server PID !BACKEND_PID! ...
        taskkill /f /t /pid !BACKEND_PID! >nul 2>&1
    )
    del /f /q ".securecloud_backend.pid" >nul 2>&1
)

:: Anything still listening on port 8000 (e.g. started manually with python backend/run.py)
powershell -NoProfile -Command "try { (Get-NetTCPConnection -LocalPort 8000 -State Listen -ErrorAction SilentlyContinue).OwningProcess | Select-Object -Unique | ForEach-Object { if ($_ -gt 4) { Stop-Process -Id $_ -Force -ErrorAction SilentlyContinue; Write-Host ('Stopped process on port 8000, PID ' + $_) } } } catch {}"

echo SecureCloud stopped.
