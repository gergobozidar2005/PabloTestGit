@echo off
rem Runs install.ps1 even where Windows blocks PowerShell scripts by default.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1"
if errorlevel 1 (
  echo.
  echo Installation did not finish. See the message above.
)
pause
