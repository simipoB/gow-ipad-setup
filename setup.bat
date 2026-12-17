@echo off
rem God of War iPad setup: double-click to build the iPad app from your Steam copy (see README.md).
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup.ps1" %*
pause
