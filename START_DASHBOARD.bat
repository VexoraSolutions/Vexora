@echo off
title VEXORA - Web Control Center (http://127.0.0.1:8050)
cd /d "%~dp0windows_brain"
if exist "venv\Scripts\activate.bat" (
    call "venv\Scripts\activate.bat"
) else if exist "%USERPROFILE%\venv\Scripts\activate.bat" (
    call "%USERPROFILE%\venv\Scripts\activate.bat"
)
echo [VEXORA] Launching Web Control Center at http://127.0.0.1:8050 ...
start "" /b powershell -NoProfile -Command "Start-Sleep -Seconds 2; Start-Process 'http://127.0.0.1:8050'"
python dashboard.py
pause
