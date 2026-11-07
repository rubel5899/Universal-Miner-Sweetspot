@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

where py >nul 2>nul
if %errorlevel%==0 (
  set PY=py -3
) else (
  set PY=python
)

echo ============================================================
echo   Sweep several miners, one after another
echo ============================================================
echo.
echo Enter the IPs separated by spaces or commas, for example:
echo   192.168.0.154 192.168.0.155 192.168.0.156
echo.
set /p LIST=Miner IPs:

if "%LIST%"=="" goto :end
set LIST=%LIST:,= %

echo.
echo --- Detecting every miner first (read-only) ---
for %%A in (%LIST%) do (
  echo.
  echo [%%A]
  %PY% sweetspot.py scan %%A
)

echo.
echo ============================================================
echo Review the detection output above. Miners that are not open
echo source or not programmable will be skipped automatically.
echo ============================================================
set /p GO=Sweep all programmable miners now? [y/N]:
if /i not "%GO%"=="y" goto :end

for %%A in (%LIST%) do (
  echo.
  echo ############################################################
  echo #  Sweeping %%A
  echo ############################################################
  %PY% sweetspot.py run %%A --yes
)

echo.
echo All sweeps finished. Reports are in the runs\ folder.

:end
pause
endlocal
