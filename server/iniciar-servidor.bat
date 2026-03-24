@echo off
title CS 1.6 Reforged - servidor
cd /d "%~dp0"

echo Instalando dependencias si hace falta...
call npm.cmd install
if errorlevel 1 (
  echo.
  echo Error: no se pudo ejecutar npm.cmd. Instala Node.js desde https://nodejs.org/
  pause
  exit /b 1
)

echo.
echo El servidor abrira el navegador solo cuando este listo (http://127.0.0.1:3000).
echo Cierra esta ventana para parar el servidor.
echo.
node index.js
pause
