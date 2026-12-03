@echo off
setlocal
cd /d "%~dp0"
where python >nul 2>nul
if not errorlevel 1 (
    python -c "import sys;sys.exit(sys.version_info < (3,10))" >nul 2>nul
    if not errorlevel 1 goto usepython
)
where py >nul 2>nul
if not errorlevel 1 (
    py -3 -c "import sys;sys.exit(sys.version_info < (3,10))" >nul 2>nul
    if not errorlevel 1 goto usepy
)
echo Install Python 3.10 or newer from https://www.python.org/downloads/ and run this file again.
pause
exit /b 1
:usepython
python -B server.py --open-browser
goto done
:usepy
py -3 -B server.py --open-browser
:done
if errorlevel 1 pause
