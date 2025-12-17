@echo off
REM =====================================================
REM Cage Monitor - Installation Script
REM Script de Instalação do Cage Monitor
REM =====================================================

echo.
echo ============================================
echo    Cage Monitor - Instalador / Installer
echo ============================================
echo.

REM Check Python
python --version >nul 2>&1
if errorlevel 1 (
    echo [ERRO/ERROR] Python nao encontrado / Python not found
    echo Instale Python 3.10+ de / Install Python 3.10+ from: https://python.org
    pause
    exit /b 1
)

echo [OK] Python encontrado / Python found

REM Create virtual environment
echo.
echo Criando ambiente virtual... / Creating virtual environment...
python -m venv venv
if errorlevel 1 (
    echo [ERRO/ERROR] Falha ao criar venv / Failed to create venv
    pause
    exit /b 1
)

REM Activate and install
echo.
echo Instalando dependencias... / Installing dependencies...
call venv\Scripts\activate.bat
pip install --upgrade pip --quiet
pip install -e . --quiet

REM Install optional dependencies
echo.
echo Instalando dependencias opcionais... / Installing optional dependencies...
pip install pefile watchdog --quiet

echo.
echo ============================================
echo    Instalacao concluida! / Installation complete!
echo ============================================
echo.
echo Para executar / To run:
echo    venv\Scripts\activate
echo    cage
echo.
echo Ou diretamente / Or directly:
echo    venv\Scripts\python -m cage
echo.

pause
