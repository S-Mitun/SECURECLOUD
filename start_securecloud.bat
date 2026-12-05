@echo off
:: SecureCloud - one-click local launcher (double-click on Windows).
:: Delegates to start_securecloud.ps1, which builds the web app if needed,
:: starts the server on http://127.0.0.1:8000 and opens the browser.
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0start_securecloud.ps1"
if %ERRORLEVEL% NEQ 0 pause
