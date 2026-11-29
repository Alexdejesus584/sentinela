@echo off
setlocal
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
set "SCRIPT_DIR=%~dp0"

if exist "%SCRIPT_DIR%.venv\Scripts\sentinela.exe" (
    "%SCRIPT_DIR%.venv\Scripts\sentinela.exe" %*
    exit /b %ERRORLEVEL%
)

if exist "%USERPROFILE%\.local\bin\sentinela.exe" (
    "%USERPROFILE%\.local\bin\sentinela.exe" %*
    exit /b %ERRORLEVEL%
)

where sentinela >nul 2>nul
if %ERRORLEVEL% EQU 0 (
    sentinela %*
    exit /b %ERRORLEVEL%
)

echo [SENTINELA] Ferramenta ainda nao instalada nesta maquina.
echo Execute primeiro: powershell -ExecutionPolicy Bypass -File "%SCRIPT_DIR%instalar.ps1"
exit /b 1
