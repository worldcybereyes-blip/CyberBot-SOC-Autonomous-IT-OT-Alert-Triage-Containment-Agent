@echo off
setlocal enabledelayedexpansion
chcp 65001 >nul
set PYTHONUTF8=1

echo ============================================================================
echo   CyberBot-SOC - Autonomous IT/OT Alert Triage ^& Containment Agent
echo   Windows One-Click Launcher (Zero External Dependencies Required)
echo ============================================================================
echo.

cd /d "%~dp0"

where py >nul 2>&1
if %ERRORLEVEL%==0 (
    set PYTHON_CMD=py -3
) else (
    where python >nul 2>&1
    if %ERRORLEVEL%==0 (
        set PYTHON_CMD=python
    ) else (
        echo [ERROR] Python 3.8+ was not found in PATH.
        echo Please install Python 3 from https://www.python.org/downloads/
        pause
        exit /b 1
    )
)

echo [1/3] Running IT-to-OT Robotic Controller Investigation and Benchmark...
%PYTHON_CMD% main.py --all
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Execution failed.
    pause
    exit /b 1
)

echo.
echo [2/3] Running Automated Unit and Guardrail Safety Tests...
%PYTHON_CMD% -m unittest discover -s tests -v
if %ERRORLEVEL% neq 0 (
    echo [ERROR] One or more unit tests failed.
    pause
    exit /b 1
)

echo.
echo [3/3] Complete! Generated reports are saved in sample_reports\
echo       To test interactive OT analyst sign-off, run: %PYTHON_CMD% main.py --interactive
echo.
pause
