@echo off
rem Compatibility launcher: shortcuts and notes that call "console.bat" land
rem here. The real launcher is Open-Console.bat; hand over to it unchanged so
rem there is only one startup path to maintain.
call "%~dp0Open-Console.bat" %*
exit /b %ERRORLEVEL%
