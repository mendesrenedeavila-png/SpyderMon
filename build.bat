@echo off
REM SpyderMon Build Script for Windows
REM This script creates a standalone executable

echo ========================================
echo SpyderMon Build Script
echo ========================================
echo.

REM Activate virtual environment if exists
if exist "venv\Scripts\activate.bat" (
    echo Activating virtual environment...
    call venv\Scripts\activate.bat
)

REM Install build dependencies
echo Installing build dependencies...
pip install pyinstaller>=6.0.0

REM Build executable
echo.
echo Building SpyderMon executable...
pyinstaller --clean spydermon.spec

if %ERRORLEVEL% == 0 (
    echo.
    echo ========================================
    echo Build successful!
    echo Executable: dist\SpyderMon.exe
    echo ========================================
) else (
    echo.
    echo ========================================
    echo Build failed! Check errors above.
    echo ========================================
    exit /b 1
)

REM Create installer with NSIS (if available)
if exist "C:\Program Files (x86)\NSIS\makensis.exe" (
    echo.
    echo Creating installer...
    "C:\Program Files (x86)\NSIS\makensis.exe" installer.nsi
)

echo.
echo Build process complete.
pause
