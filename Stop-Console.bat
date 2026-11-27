@echo off
setlocal EnableExtensions
cd /d "%~dp0"
title Universal Miner Sweet Spot - Stop console

if not defined SWEETSPOT_STATE_DIR set "SWEETSPOT_STATE_DIR=%LOCALAPPDATA%\Universal-Miner-Sweetspot"
if not defined SWEETSPOT_STATE_DIR set "SWEETSPOT_STATE_DIR=%USERPROFILE%\AppData\Local\Universal-Miner-Sweetspot"
set "STATE=%SWEETSPOT_STATE_DIR%\console-state.json"
set "PS_STATE=%STATE%"

echo Stopping the Universal Miner Sweet Spot console...
echo.
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='SilentlyContinue'; function Test-SafeUrl { param([string]$u); $x=$null; if (-not [uri]::TryCreate($u,[UriKind]::Absolute,[ref]$x)) { return $false }; return ($x.Scheme -eq 'http' -and [string]::IsNullOrEmpty($x.UserInfo) -and ($x.Host -eq '127.0.0.1' -or $x.Host -eq 'localhost') -and $x.Port -gt 0 -and [string]::IsNullOrEmpty($x.Query) -and [string]::IsNullOrEmpty($x.Fragment)) }; $stateFile=$env:PS_STATE; if (-not (Test-Path -LiteralPath $stateFile)) { 'The console is not running (no console-state.json).'; exit 0 }; try { $s=Get-Content -LiteralPath $stateFile -Raw -ErrorAction Stop | ConvertFrom-Json } catch { 'console-state.json could not be read; nothing was stopped.'; exit 0 }; $consolePid=0; if ((-not [int]::TryParse([string]$s.pid, [ref]$consolePid)) -or $consolePid -le 0) { 'console-state.json has no valid PID; nothing was stopped.'; exit 0 }; $proc=Get-Process -Id $consolePid -ErrorAction SilentlyContinue; if (-not $proc) { try { $again=Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json; if ([string]$again.pid -eq [string]$consolePid) { Remove-Item -LiteralPath $stateFile -Force } } catch {}; 'The console is not running.'; exit 0 }; $ci=Get-CimInstance Win32_Process -Filter ('ProcessId=' + $consolePid); $cmd=[string]$ci.CommandLine; if ($cmd -notmatch 'Universal-Miner-Sweetspot\.exe' -and $cmd -notmatch 'sweetspot\.py') { 'The recorded PID ' + $consolePid + ' is not this console; nothing was stopped.'; exit 2 }; $port=0; if ((-not [int]::TryParse([string]$s.port, [ref]$port)) -or $port -le 0 -or $port -gt 65535) { 'console-state.json has no valid port; nothing was stopped.'; exit 2 }; $owner=@(Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.OwningProcess -eq $consolePid }); if ($owner.Count -eq 0) { 'The recorded PID does not own console port ' + $port + '; nothing was stopped.'; exit 2 }; $url=[string]$s.url; $srv=''; $x=$null; if ([uri]::TryCreate($url,[UriKind]::Absolute,[ref]$x) -and $x.Scheme -eq 'http' -and [string]::IsNullOrEmpty($x.UserInfo) -and ($x.Host -eq '127.0.0.1' -or $x.Host -eq 'localhost') -and $x.Port -gt 0 -and [string]::IsNullOrEmpty($x.Query) -and [string]::IsNullOrEmpty($x.Fragment)) { try { $r=Invoke-WebRequest -Uri $url -Method Head -UseBasicParsing -TimeoutSec 3 -ErrorAction Stop; $srv=[string]$r.Headers['Server'] } catch {} }; if ($srv -notlike 'SweetspotConsole*') { 'The recorded PID no longer serves this console; nothing was stopped.'; exit 2 }; Stop-Process -Id $consolePid -Force; Start-Sleep -Milliseconds 300; try { $again=Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json; if ([string]$again.pid -eq [string]$consolePid) { Remove-Item -LiteralPath $stateFile -Force } } catch {}; 'Console stopped (PID ' + $consolePid + '). No other program was touched.'"

echo.
pause
endlocal
