@echo off
rem Copies your GodOfWar folder into the God of War app on the iPad over USB (run setup.bat first).
rem Resumable: run it again after any interruption. Options: --dry-run, --workers N, --bundle-id ID
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0tools\copy_to_ipad.ps1" %*
pause
