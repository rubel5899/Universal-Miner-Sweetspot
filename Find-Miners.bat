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
echo   Find miners on your network  (read-only, nothing changed)
echo ============================================================
echo.
echo Leave this empty to search the network this PC is on,
echo or type a subnet such as 192.168.0.0/24 or 192.168.1
echo.
set /p SUBNET=Subnet [automatic]:

echo.
if "%SUBNET%"=="" (
  %PY% sweetspot.py discover
) else (
  %PY% sweetspot.py discover --subnet %SUBNET%
)

echo.
if exist "network-report.html" (
  echo A browser report was saved as:
  echo   %CD%\network-report.html
  echo.
  echo Clicking a miner IP opens that miner's Sweet Spot page, and only
  echo the web console can serve it.  Start the console first.
  echo.
  set /p OPENHTML=Open the console report now? [Y/n]:
  if /i not "%OPENHTML%"=="n" call "%~dp0Open-Console.bat"
  echo.
)

echo The miners above are numbered. Run this again any time to
echo re-scan, or use Start-Sweetspot.bat once you know the IP.
echo.
pause
endlocal
