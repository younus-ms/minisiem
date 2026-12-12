@echo off
chcp 65001 >nul
title MiniSIEM v3 - SOC log analysis
cd /d "%~dp0"

where node >nul 2>nul
if errorlevel 1 goto nonode

echo Starting MiniSIEM ...
echo The token will be printed below. Keep this window open.
echo.
start "" http://127.0.0.1:8088
node server\main.js
echo.
echo The server has stopped.
pause
exit /b 0

:nonode
echo.
echo Node.js is not installed.
echo Install Node 18 or newer from https://nodejs.org and run this file again.
echo.
pause
exit /b 1
