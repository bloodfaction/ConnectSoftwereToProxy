@echo off
REM c2p launcher (Windows) — checks Python, installs missing pieces, then
REM starts the dashboard.  Extra arguments are forwarded to "c2p serve".
cd /d "%~dp0"

set "PYEXE="
where py >nul 2>nul && set "PYEXE=py -3"
if not defined PYEXE (
    where python >nul 2>nul && set "PYEXE=python"
)
if not defined PYEXE (
    echo خطا: پایتون 3.9 یا بالاتر پیدا نشد.
    echo پایتون را از https://www.python.org نصب کنید و دوباره اجرا کنید.
    pause
    exit /b 1
)

%PYEXE% -m c2p.bootstrap %*
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" pause
exit /b %RC%
