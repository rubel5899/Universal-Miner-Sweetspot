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
echo   Miner firmware scan  (read-only, nothing is changed)
echo ============================================================
echo.
set /p IP=Enter the miner IP address (e.g. 192.168.0.154):
if "%IP%"=="" goto :end

%PY% sweetspot.py scan %IP%
echo.
echo The generated configuration for this miner was saved in the
echo devices\ folder.
echo.

:end
pause
endlocal
