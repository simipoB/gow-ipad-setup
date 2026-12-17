# copy_to_ipad.bat: installs pymobiledevice3 (Apple device protocols) into the setup's Python the first
# time, then runs copy_to_ipad.py with the game folder setup.bat found.
$ErrorActionPreference = 'Continue'
$Root = Split-Path $PSScriptRoot
$VPy = Join-Path $Root 'deps\venv\Scripts\python.exe'
$PathFile = Join-Path $Root 'deps\game_path.txt'
if (-not (Test-Path $VPy) -or -not (Test-Path $PathFile)) {
    Write-Host 'Run setup.bat first.' -ForegroundColor Red; exit 1
}
& $VPy -c "import pymobiledevice3" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host 'Installing pymobiledevice3 (talks to the iPad over USB; once, about 300 MB)...'
    & $VPy -m pip install --disable-pip-version-check -q "pymobiledevice3==11.64.0"
    if ($LASTEXITCODE -ne 0) { Write-Host 'pip could not install pymobiledevice3' -ForegroundColor Red; exit 1 }
}
$Game = (Get-Content $PathFile -Raw).Trim()
& $VPy -I (Join-Path $PSScriptRoot 'copy_to_ipad.py') --game $Game @args
exit $LASTEXITCODE
