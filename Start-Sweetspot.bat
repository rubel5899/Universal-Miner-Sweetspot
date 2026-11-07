@echo off
setlocal
cd /d "%~dp0"

where py >nul 2>nul
if %errorlevel%==0 (
  set PY=py -3
) else (
  set PY=python
)

echo ============================================================
echo   Universal Miner Sweet-Spot Finder
echo ============================================================
echo.
echo This tool finds the firmware of a miner, checks whether it is
echo open source and programmable, then sweeps the firmware's own
echo limits to find the most efficient setting.
echo.
echo The miner's original settings are restored when the sweep ends.
echo.

set /p IP=Enter the miner IP address (e.g. 192.168.0.154):
if "%IP%"=="" goto :cancel

echo.
echo --- Step 1: detect firmware (read-only) ---
%PY% sweetspot.py scan %IP%
if errorlevel 5 (
  echo.
  echo This miner cannot be swept automatically. See the messages above.
  goto :end
)

echo.
set /p GO=Start the sweep now? [y/N]:
if /i not "%GO%"=="y" goto :end

echo.
echo --- Step 2: sweep ---
%PY% sweetspot.py run %IP% --yes
echo.
echo Results are in the runs\ folder. Open report.html there.
goto :end

:cancel
echo Nothing entered - exiting.

:end
echo.
pause
endlocal
