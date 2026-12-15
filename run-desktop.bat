@echo off
setlocal EnableExtensions

cd /d "%~dp0"

set "VENV_PYTHON=%~dp0.venv\Scripts\python.exe"
set "VENV_PYTHONW=%~dp0.venv\Scripts\pythonw.exe"

if not exist "%VENV_PYTHON%" (
    echo [codex-py] Virtual environment not found. Running uv sync --extra desktop...
    uv sync --extra desktop
    if errorlevel 1 (
        echo [codex-py] Failed to sync environment. Make sure uv is installed and in PATH.
        pause
        exit /b 1
    )
)

"%VENV_PYTHON%" -c "import PySide6, qasync" >nul 2>&1
if errorlevel 1 (
    echo [codex-py] Installing desktop dependencies via uv sync --extra desktop...
    uv sync --extra desktop
    if errorlevel 1 (
        echo [codex-py] Failed to install desktop dependencies.
        pause
        exit /b 1
    )
)

if "%~1"=="--smoke-exit" (
    "%VENV_PYTHON%" -m codex_desktop.main %*
    exit /b %errorlevel%
)

if exist "%VENV_PYTHONW%" (
    start "" "%VENV_PYTHONW%" -m codex_desktop.main %*
) else (
    start "" "%VENV_PYTHON%" -m codex_desktop.main %*
)

endlocal
exit /b 0
