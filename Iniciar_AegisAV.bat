@echo off
chcp 65001 >nul
title AegisGuard Antivirus
cd /d "%~dp0"

echo ========================================================
echo   Iniciando AegisGuard Antivirus...
echo ========================================================

where node >nul 2>nul
if %ERRORLEVEL% NEQ 0 (
  echo [ERRO] Node.js nao encontrado no PATH. Instale o Node.js 18+ para executar.
  pause
  exit /b 1
)

start "" /B node server.js
timeout /t 2 /nobreak >nul

set "URL=http://127.0.0.1:47890"

if exist "%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe" (
  start "" "%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe" --app=%URL% --window-size=1320,860
) else if exist "%ProgramFiles%\Microsoft\Edge\Application\msedge.exe" (
  start "" "%ProgramFiles%\Microsoft\Edge\Application\msedge.exe" --app=%URL% --window-size=1320,860
) else if exist "%ProgramFiles%\Google\Chrome\Application\chrome.exe" (
  start "" "%ProgramFiles%\Google\Chrome\Application\chrome.exe" --app=%URL% --window-size=1320,860
) else (
  start "" "%URL%"
)

echo.
echo Interface aberta em %URL%
echo Mantenha esta janela aberta enquanto utiliza o AegisGuard.
echo Pressione CTRL+C para encerrar o motor do antivirus.
echo.
pause >nul
