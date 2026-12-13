@echo off
REM c2p launcher (Windows) - checks Python, installs missing pieces, then
REM starts the dashboard. Extra arguments are forwarded to "c2p serve".
cd /d "%~dp0"

set "PYEXE="
where py >nul 2>nul && set "PYEXE=py -3"
if not defined PYEXE (
    where python >nul 2>nul && set "PYEXE=python"
)
if not defined PYEXE (
    echo Error: Python 3.9 or newer was not found.
    echo Install Python from https://www.python.org and run this file again.
    pause
    exit /b 1
)

%PYEXE% -m c2p.bootstrap %*
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" pause
exit /b %RC%
