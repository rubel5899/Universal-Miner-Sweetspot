@echo off
setlocal EnableExtensions
cd /d "%~dp0"
title Universal Miner Sweet Spot - Stop console

rem Stops the web console (python/pythonw running "sweetspot.py web").
rem A running sweep is left alone on purpose: the CLI finishes the point in
rem progress and restores the original miner settings.
rem It also stops the one thing known to squat the console's port: a plain
rem "python -m http.server 8765" left over from an earlier session. Any other
rem program that holds port 8765 is reported by the console itself, never killed.
echo Stopping the Universal Miner web console...
echo.

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
 "$p = @(Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*sweetspot.py web*' -and $_.Name -match '^(python|pythonw|py|pyw)(\.exe)?$' });" ^
 "if ($p.Count -eq 0) { 'The console is not running.' } else { $p | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }; 'Console stopped.' }"

echo.
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
 "$ErrorActionPreference='SilentlyContinue';" ^
 "$port=8765;" ^
 "$squat=@(Get-CimInstance Win32_Process | Where-Object { $_.Name -match '^(python|pythonw)\.exe$' -and $_.CommandLine -match '-m\s+http\.server' -and $_.CommandLine -match ('\s'+$port+'(\s|$)') });" ^
 "if ($squat.Count -eq 0) { 'Port ' + $port + ' is free for the console.'; exit 0 };" ^
 "foreach ($p in $squat) { 'Stopping stale static file server, PID ' + $p.ProcessId + ': ' + $p.CommandLine; Stop-Process -Id $p.ProcessId -Force };" ^
 "'Port ' + $port + ' is free for the console.'"

echo.
pause
endlocal
