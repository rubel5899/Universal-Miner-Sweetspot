@echo off
setlocal EnableExtensions
cd /d "%~dp0"
title Universal Miner Sweet Spot - Console

if not defined SWEETSPOT_STATE_DIR set "SWEETSPOT_STATE_DIR=%LOCALAPPDATA%\Universal-Miner-Sweetspot"
if not defined SWEETSPOT_STATE_DIR set "SWEETSPOT_STATE_DIR=%USERPROFILE%\AppData\Local\Universal-Miner-Sweetspot"
set "STATE=%SWEETSPOT_STATE_DIR%\console-state.json"
set "SWEETSPOT_CONSOLE_LOG=%SWEETSPOT_STATE_DIR%\console-startup.log"
set "URLFILE=%TEMP%\sweetspot-console-url-%RANDOM%.txt"

rem --- PowerShell values travel through the environment, not quoted strings --
set "PS_STATE=%STATE%"
set "PS_URLFILE=%URLFILE%"
set "PS_LOG=%SWEETSPOT_CONSOLE_LOG%"
set "PS_APPDIR=%CD%"
set "PS_LAUNCH_KIND="
set "PS_PYEXE="
set "PS_PYARGS="

echo ============================================================
echo   Universal Miner Sweet Spot - local web console
echo   Folder: %CD%
echo   State:  %SWEETSPOT_STATE_DIR%
echo ============================================================
echo.

if not exist "%SWEETSPOT_STATE_DIR%" mkdir "%SWEETSPOT_STATE_DIR%" 2>nul
if not exist "%SWEETSPOT_STATE_DIR%" goto :nostate
if not exist "minerscan\webui.py" goto :nofiles

rem --- use the EXE when present; source launchers remain supported --------
set "LAUNCH_KIND="
if exist "Universal-Miner-Sweetspot.exe" set "LAUNCH_KIND=exe"
if defined LAUNCH_KIND goto :haveapp
python -c "import sys" >nul 2>nul
if not errorlevel 1 (
  set "PYEXE=python"
  set "PYARGS="
  goto :havepy
)
py -3 -c "import sys" >nul 2>nul
if not errorlevel 1 (
  set "PYEXE=py"
  set "PYARGS=-3"
  goto :havepy
)
goto :nopython
:haveapp
set "PS_LAUNCH_KIND=exe"
goto :checkrunning
:havepy
set "PS_LAUNCH_KIND=py"
set "PS_PYEXE=%PYEXE%"
set "PS_PYARGS=%PYARGS%"

rem --- is this console already running? ----------------------------------
rem The port is read from console-state.json. Identity comes from the HTTP
rem Server header, so a foreign program on any port is never mistaken for the
rem console and never stopped.
:checkrunning
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='SilentlyContinue'; $stateFile=$env:PS_STATE; $urlFile=$env:PS_URLFILE; if (Test-Path -LiteralPath $stateFile) { try { $s=Get-Content -LiteralPath $stateFile -Raw -ErrorAction Stop | ConvertFrom-Json; $url=[string]$s.url; $x=$null; if ([uri]::TryCreate($url,[UriKind]::Absolute,[ref]$x) -and $x.Scheme -eq 'http' -and [string]::IsNullOrEmpty($x.UserInfo) -and ($x.Host -eq '127.0.0.1' -or $x.Host -eq 'localhost') -and $x.Port -gt 0 -and [string]::IsNullOrEmpty($x.Query) -and [string]::IsNullOrEmpty($x.Fragment)) { $r=Invoke-WebRequest -Uri $url -Method Head -UseBasicParsing -TimeoutSec 3 -ErrorAction Stop; $srv=[string]$r.Headers['Server']; if ($srv -like 'SweetspotConsole*') { [IO.File]::WriteAllText($urlFile,$url); exit 11 } } } catch {} }; exit 10"
set "PRE=%ERRORLEVEL%"
if "%PRE%"=="11" (
  echo The console is already running - opening its dashboard.
  set /p "URL="<"%URLFILE%"
  del /q "%URLFILE%" >nul 2>nul
  if not "%SWEETSPOT_NO_BROWSER%"=="1" start "" "%URL%"
  exit /b 0
)

echo Starting the console in the background. This window closes when it is
echo ready; the browser then opens the URL the console actually bound.
echo Foreign programs are never stopped. Stop this console with Stop-Console.bat.
echo Startup diagnostics: %SWEETSPOT_CONSOLE_LOG%
echo.

powershell -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='SilentlyContinue'; function Test-SafeUrl { param([string]$u); $x=$null; if (-not [uri]::TryCreate($u,[UriKind]::Absolute,[ref]$x)) { return $false }; return ($x.Scheme -eq 'http' -and [string]::IsNullOrEmpty($x.UserInfo) -and ($x.Host -eq '127.0.0.1' -or $x.Host -eq 'localhost') -and $x.Port -gt 0 -and [string]::IsNullOrEmpty($x.Query) -and [string]::IsNullOrEmpty($x.Fragment)) }; $stateFile=$env:PS_STATE; $urlFile=$env:PS_URLFILE; $appDir=$env:PS_APPDIR; if ($env:PS_LAUNCH_KIND -eq 'exe') { $exe=Join-Path $appDir 'Universal-Miner-Sweetspot.exe'; $p=Start-Process -FilePath $exe -ArgumentList @('web','--host','127.0.0.1') -WorkingDirectory $appDir -WindowStyle Hidden -PassThru } else { $pyArgs=@(); if ($env:PS_PYARGS) { $pyArgs += $env:PS_PYARGS }; $pyArgs += @('sweetspot.py','web','--host','127.0.0.1'); $p=Start-Process -FilePath $env:PS_PYEXE -ArgumentList $pyArgs -WorkingDirectory $appDir -WindowStyle Hidden -PassThru }; $deadline=(Get-Date).AddSeconds(90); $ok=$false; do { Start-Sleep -Milliseconds 300; if ($p) { $p.Refresh(); if ($p.HasExited) { break } }; if (Test-Path -LiteralPath $stateFile) { try { $s=Get-Content -LiteralPath $stateFile -Raw -ErrorAction Stop | ConvertFrom-Json; $statePid=0; $stateParent=0; [void][int]::TryParse([string]$s.pid,[ref]$statePid); [void][int]::TryParse([string]$s.launcher_pid,[ref]$stateParent); if (($statePid -eq $p.Id -or $stateParent -eq $p.Id) -and (Test-SafeUrl ([string]$s.url))) { $safeUrl=[string]$s.url; $r=Invoke-WebRequest -Uri $safeUrl -Method Head -UseBasicParsing -TimeoutSec 3 -ErrorAction Stop; $srv=[string]$r.Headers['Server']; if ($srv -like 'SweetspotConsole*') { [IO.File]::WriteAllText($urlFile,$safeUrl); $ok=$true; break } } } catch {} } } while ((Get-Date) -lt $deadline); if ($ok) { exit 0 }; if ($p) { $p.Refresh(); if (-not $p.HasExited) { $ci=Get-CimInstance Win32_Process -Filter ('ProcessId=' + $p.Id); $cmd=[string]$ci.CommandLine; if ($cmd -match 'Universal-Miner-Sweetspot\.exe' -or $cmd -match 'sweetspot\.py') { if (Test-Path -LiteralPath $stateFile) { try { $s=Get-Content -LiteralPath $stateFile -Raw -ErrorAction Stop | ConvertFrom-Json; $statePid=0; $stateParent=0; [void][int]::TryParse([string]$s.pid,[ref]$statePid); [void][int]::TryParse([string]$s.launcher_pid,[ref]$stateParent); if ($statePid -eq $p.Id -or $stateParent -eq $p.Id) { $child=Get-Process -Id $statePid -ErrorAction SilentlyContinue; if ($child) { $childCi=Get-CimInstance Win32_Process -Filter ('ProcessId=' + $statePid); $childCmd=[string]$childCi.CommandLine; $port=0; [void][int]::TryParse([string]$s.port,[ref]$port); $owner=@(Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.OwningProcess -eq $statePid }); $srv=''; if (Test-SafeUrl ([string]$s.url)) { $safeUrl=[string]$s.url; try { $r=Invoke-WebRequest -Uri $safeUrl -Method Head -UseBasicParsing -TimeoutSec 2 -ErrorAction Stop; $srv=[string]$r.Headers['Server'] } catch {} }; if (($childCmd -match 'Universal-Miner-Sweetspot\.exe' -or $childCmd -match 'sweetspot\.py') -and $owner.Count -gt 0 -and $srv -like 'SweetspotConsole*') { $child.Kill(); $child.WaitForExit(5000) | Out-Null } }; try { $again=Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json; if ([string]$again.pid -eq [string]$statePid) { Remove-Item -LiteralPath $stateFile -Force } } catch {} } } catch {} }; $p.Kill(); $p.WaitForExit(5000) | Out-Null } } }; exit 1"
if errorlevel 1 goto :startfailed
set /p "URL="<"%URLFILE%"
del /q "%URLFILE%" >nul 2>nul
if not "%SWEETSPOT_NO_BROWSER%"=="1" start "" "%URL%"
echo Console ready: %URL%
exit /b 0

:startfailed
del /q "%URLFILE%" >nul 2>nul
echo.
echo ERROR: the console did not become ready. Its own processes were cleaned up.
echo Attempts and the exact error were saved in:
echo   %SWEETSPOT_CONSOLE_LOG%
echo.
powershell -NoProfile -ExecutionPolicy Bypass -Command "$log=$env:PS_LOG; if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log -Tail 30 }"
echo.
echo No foreign program was stopped. Read the log, fix the cause, and try again.
goto :fail

:nofiles
del /q "%URLFILE%" >nul 2>nul
echo ERROR: minerscan\webui.py is missing from:
echo   %CD%
goto :fail

:nostate
del /q "%URLFILE%" >nul 2>nul
echo ERROR: the per-user state folder could not be created:
echo   %SWEETSPOT_STATE_DIR%
goto :fail

:nopython
del /q "%URLFILE%" >nul 2>nul
echo ERROR: neither the EXE nor Python was found. Run the EXE build or install Python 3.
goto :fail

:fail
echo.
pause
exit /b 2
