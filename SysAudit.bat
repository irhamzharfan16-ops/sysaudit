@echo off
REM SysAudit for Windows 10/11 - double-click to open the dashboard.
REM For full coverage: right-click this file and choose "Run as administrator".
REM Extra options are passed on, e.g.:  SysAudit.bat --no-browser
cd /d "%~dp0"
where py >nul 2>nul && (py -3 -m sysaudit --gui %* & goto end)
where python >nul 2>nul && (python -m sysaudit --gui %* & goto end)
where python3 >nul 2>nul && (python3 -m sysaudit --gui %* & goto end)
echo Python 3 was not found. Install it from https://www.python.org/downloads/ and tick "Add python.exe to PATH".
:end
echo.
pause
