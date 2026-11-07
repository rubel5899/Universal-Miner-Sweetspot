@echo off
setlocal EnableExtensions
cd /d "%~dp0"
title Universal Miner Sweet Spot - Console
set "PORT=8765"
set "BASE=http://127.0.0.1:%PORT%"
set "URL=%BASE%/network"

echo ============================================================
echo   Universal Miner Sweet Spot - local web console
echo   Folder: %CD%
echo ============================================================
echo.

if not exist "sweetspot.py" goto :nofiles
if not exist "minerscan\webui.py" goto :nofiles

rem --- the interpreter that runs this project ------------------------
set "PYEXE="
set "PYARGS="
python -c "import sys" >nul 2>nul
if not errorlevel 1 (
  set "PYEXE=python"
  goto :havepy
)
py -3 -c "import sys" >nul 2>nul
if not errorlevel 1 (
  set "PYEXE=py"
  set "PYARGS=-3"
  goto :havepy
)
goto :nopython
:havepy

rem --- who is on the console port? -----------------------------------
rem Exit codes from the check:
rem   10  the port is free
rem   11  this console is already running
rem   12  a stale static file server was holding the port and was stopped
rem   13  a different program holds the port - it is reported, never stopped
rem Reads the HTTP Server header with a raw socket, so a 404 or any other
rem status still identifies the program instead of throwing.
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='SilentlyContinue'; $port=%PORT%; $server=''; try { $c=New-Object Net.Sockets.TcpClient; $c.Connect('127.0.0.1',$port); $s=$c.GetStream(); $nl=[Environment]::NewLine; $req=[Text.Encoding]::ASCII.GetBytes('HEAD / HTTP/1.1'+$nl+'Host: 127.0.0.1'+$nl+'Connection: close'+$nl+$nl); $s.Write($req,0,$req.Length); $s.Flush(); $buf=New-Object byte[] 4096; $n=$s.Read($buf,0,$buf.Length); $text=[Text.Encoding]::ASCII.GetString($buf,0,$n); $c.Close(); $m=[regex]::Match($text,'(?im)^Server:\s*(.+)$'); if ($m.Success) { $server=$m.Groups[1].Value.Trim() } } catch {}; if ($server -like 'SweetspotConsole*') { exit 11 }; if ($server) { Write-Host ('  port '+$port+' is answered by: '+$server) }; $squat=@(Get-CimInstance Win32_Process | Where-Object { $_.Name -match '^(python|pythonw)\.exe$' -and $_.CommandLine -match '-m\s+http\.server' -and $_.CommandLine -match ('\s'+$port+'(\s|$)') }); foreach ($p in $squat) { Write-Host ('  stopping a stale static file server, PID '+$p.ProcessId+': '+$p.CommandLine); Stop-Process -Id $p.ProcessId -Force }; if ($squat.Count -gt 0) { Start-Sleep -Milliseconds 900; exit 12 }; if ($server) { Write-Host '  it is not this console; it was left alone.'; exit 13 }; exit 10"
set "PRE=%ERRORLEVEL%"

if "%PRE%"=="11" (
  echo The console is already running - opening it in your browser.
  start "" "%URL%"
  exit /b 0
)
if "%PRE%"=="13" (
  echo.
  echo ERROR: port %PORT% is held by a program that is NOT this console.
  echo That program would answer the browser instead of the console, which is
  echo exactly how /network can turn into someone else's 404.
  echo.
  echo Close that program yourself, then run this file again.
  echo Nothing was stopped and the console was not started.
  goto :fail
)
if "%PRE%"=="12" (
  echo  The port is free again. Starting the console...
  timeout /t 1 >nul
)

:start
echo.
echo Starting the console in the background. This window closes as soon as
echo the server is ready; the browser then opens %URL%.
echo The server keeps running with no window. Stop it with Stop-Console.bat.
echo Output is appended to console-server.log in this folder.
echo.
set "SWEETSPOT_CONSOLE_LOG=%CD%\console-server.log"
rem --host 0.0.0.0 lets a phone on the same network open the miner page.
set "ARGS='sweetspot.py','web','--host','0.0.0.0'"
if defined PYARGS set "ARGS='%PYARGS%','sweetspot.py','web','--host','0.0.0.0'"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='SilentlyContinue'; $p=Start-Process -FilePath '%PYEXE%' -ArgumentList @(%ARGS%) -WorkingDirectory '%CD%' -WindowStyle Hidden -PassThru; $deadline=(Get-Date).AddSeconds(20); $ok=$false; do { Start-Sleep -Milliseconds 400; try { $r=Invoke-WebRequest -Uri '%BASE%/favicon.ico' -Method Head -UseBasicParsing -TimeoutSec 3; $srv=[string]$r.Headers['Server']; if ($srv -like 'SweetspotConsole*') { $ok=$true; break } } catch {} } while ((Get-Date) -lt $deadline); if ($ok) { exit 0 }; if ($p -and -not $p.HasExited) { Stop-Process -Id $p.Id -Force }; exit 1"
if errorlevel 1 goto :startfailed
start "" "%URL%"
exit /b 0

:startfailed
echo.
echo ERROR: the console did not become ready on %BASE%.
echo Last lines of console-server.log:
echo.
powershell -NoProfile -ExecutionPolicy Bypass -Command "if (Test-Path 'console-server.log') { Get-Content 'console-server.log' -Tail 30 }"
echo.
echo The console is NOT running. Read the messages above, fix the cause,
echo then run this file again.
echo.
pause
exit /b 2

:nofiles
echo ERROR: sweetspot.py or minerscan\webui.py is missing from:
echo   %CD%
echo Run this file from the Universal-Miner-Sweetspot folder.
goto :fail

:nopython
echo ERROR: Python was not found. Install Python 3 and make sure "python"
echo or "py" works in a command prompt, then run this file again.
goto :fail

:fail
echo.
pause
exit /b 2
