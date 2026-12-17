# God of War iPad setup: builds the iPad app from your own Steam copy of God of War (Windows).
# Run setup.bat (or: powershell -ExecutionPolicy Bypass -File setup.ps1). Options:
#   -GamePath <folder>    the GodOfWar folder of your Steam library (found by itself when left out)
#   -P12 <file> -P12Password <pw> -Profile <file.mobileprovision>   sign with your own Apple certificate
#   -BundleId <id>        the app's bundle identifier (default com.gowport.gow)
#   -Jobs <n>             parallel compile jobs (default: every CPU thread)
#   -Llvm <bin folder>    use this LLVM instead of downloading LLVM 20.1.8
#   -Pack <folder or zip> use this runtime pack instead of downloading it
#   -OwnPython            ignore the PC's Python and install Python 3.13 into deps\python
param(
    [string]$GamePath,
    [string]$P12,
    [string]$P12Password,
    [string]$Profile,
    [string]$BundleId,
    [int]$Jobs = 0,
    [string]$Llvm,
    [string]$Pack,
    [switch]$OwnPython
)
# native tools write progress to stderr, which Windows PowerShell 5.1 turns into errors under 'Stop':
# exit codes are checked instead, and cmdlets that must not fail carry -ErrorAction Stop
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$Root = $PSScriptRoot
$Deps = Join-Path $Root 'deps'
$Game = Get-Content (Join-Path $Root 'game\game.json') -Raw | ConvertFrom-Json
New-Item -ItemType Directory -Force $Deps | Out-Null

$LlvmVersion = '20.1.8'
$LlvmTar = "clang+llvm-$LlvmVersion-x86_64-pc-windows-msvc"
$LlvmUrl = "https://github.com/llvm/llvm-project/releases/download/llvmorg-$LlvmVersion/$LlvmTar.tar.xz"
$LlvmSha = 'F229769F11D6A6EDC8ADA599C0CDA964B7DEE6AB1A08C6CF9DD7F513E85B107F'
$RcsVersion = '0.29.0'
$RcsUrl = "https://github.com/indygreg/apple-platform-rs/releases/download/apple-codesign%2F$RcsVersion/apple-codesign-$RcsVersion-x86_64-pc-windows-msvc.zip"
$RcsSha = '54BB500E2DA7A8DE02FCAE0F331D1CAC6E6D7173B4281042FF9C528BA3159AAA'
$IcedVersion = '1.22.0'
$PyVersion = '3.13.11'
$PyUrl = "https://www.python.org/ftp/python/$PyVersion/python-$PyVersion-amd64.exe"
$PySha = '30D4654B3EAC7DDFDF2682DB4C8DCB490F3055F4F33C6906D6B828F680152101'

function Say($m) { Write-Host $m }
function Step($m) { Write-Host ''; Write-Host "== $m" -ForegroundColor Cyan }
function Fail($m) { Write-Host ''; Write-Host "ERROR: $m" -ForegroundColor Red; exit 1 }

function Get-File($url, $dest, $sha) {
    if ((Test-Path $dest) -and ($sha -notmatch '_SHA256$') -and ((Get-FileHash $dest -Algorithm SHA256).Hash -eq $sha)) { return }
    Say "  downloading $url"
    & curl.exe -L --fail --retry 3 -o "$dest.part" $url
    if ($LASTEXITCODE -ne 0) { Fail "download failed: $url" }
    if ($sha -notmatch '_SHA256$') {
        $h = (Get-FileHash "$dest.part" -Algorithm SHA256).Hash
        if ($h -ne $sha) { Remove-Item "$dest.part"; Fail "the download of $url is damaged (SHA-256 $h); run the setup again" }
    }
    Move-Item -Force "$dest.part" $dest -ErrorAction Stop
}

Write-Host 'God of War iPad setup' -ForegroundColor White
Say 'Builds the iPad app from YOUR Steam copy of God of War. Nothing from the game is downloaded.'

# ------------------------------------------------------------------------------------------- Python
Step 'Python'
$Py = $null
foreach ($c in $(if ($OwnPython) { @() } else { @(@('py', '-3'), @('python')) })) {
    try {
        $v = & $c[0] $c[1..9] -c 'import sys; print(sys.version_info >= (3, 11), sys.executable)' 2>$null
        if ($LASTEXITCODE -eq 0 -and $v -match '^True (.+)$') { $Py = $Matches[1]; break }
    } catch {}
}
$OwnPy = Join-Path $Deps 'python\python.exe'
if (-not $Py -and (Test-Path $OwnPy)) { $Py = $OwnPy }
if (-not $Py) {
    # none on this PC: Python.org's installer, for this user only, into deps\python (no admin rights,
    # nothing added to PATH; Windows lists it under installed apps as Python 3.13)
    Say "  no Python 3.11+ found: installing Python $PyVersion into deps\python (about 30 MB)"
    $exe = Join-Path $Deps "python-$PyVersion-amd64.exe"
    Get-File $PyUrl $exe $PySha
    $p = Start-Process -FilePath $exe -Wait -PassThru -ArgumentList @('/quiet', 'InstallAllUsers=0',
        "TargetDir=`"$(Join-Path $Deps 'python')`"", 'PrependPath=0', 'Include_launcher=0', 'Include_test=0',
        'Include_doc=0', 'Include_tcltk=0', 'Shortcuts=0', 'AssociateFiles=0')
    if ($p.ExitCode -ne 0 -or -not (Test-Path $OwnPy)) {
        Fail ("Python could not be installed (code $($p.ExitCode)). Install Python 3.11 or newer from " +
              "https://www.python.org/downloads/ yourself, then run the setup again.")
    }
    Remove-Item $exe
    $Py = $OwnPy
}
$Venv = Join-Path $Deps 'venv'
$VPy = Join-Path $Venv 'Scripts\python.exe'
if (-not (Test-Path $VPy)) {
    Say "  making a private Python environment in deps\venv"
    & $Py -m venv $Venv
    if ($LASTEXITCODE -ne 0) { Fail 'could not make the Python environment' }
}
& $VPy -c "import iced_x86" 2>$null
if ($LASTEXITCODE -ne 0) {
    Say "  installing iced-x86 $IcedVersion (x86 decoder the lifter uses)"
    & $VPy -m pip install --disable-pip-version-check -q "iced-x86==$IcedVersion"
    if ($LASTEXITCODE -ne 0) { Fail 'pip could not install iced-x86' }
}
Say "  ok ($(& $VPy -c 'import sys; print(sys.version.split()[0])'))"

# --------------------------------------------------------------------------------------------- LLVM
Step "LLVM $LlvmVersion (compiler and linker)"
if (-not $Llvm) {
    $Llvm = Join-Path $Deps 'llvm\bin'
    if (-not ((Test-Path (Join-Path $Llvm 'clang++.exe')) -and (Test-Path (Join-Path $Llvm 'ld64.lld.exe')))) {
        $tar = Join-Path $Deps "$LlvmTar.tar.xz"
        Say '  about 900 MB to download once; only the compiler and linker are kept (~200 MB)'
        Get-File $LlvmUrl $tar $LlvmSha
        $dst = Join-Path $Deps 'llvm'
        New-Item -ItemType Directory -Force $dst | Out-Null
        Say '  unpacking'
        & tar.exe -xf $tar -C $dst --strip-components=1 "$LlvmTar/bin/clang++.exe" "$LlvmTar/bin/ld64.lld.exe"
        if ($LASTEXITCODE -ne 0) { Fail "could not unpack $tar" }
        Remove-Item $tar
    }
}
foreach ($t in 'clang++.exe', 'ld64.lld.exe') {
    if (-not (Test-Path (Join-Path $Llvm $t))) { Fail "$t not found in $Llvm" }
}
Say "  ok ($((& (Join-Path $Llvm 'clang++.exe') --version)[0]))"

# ---------------------------------------------------------------------------------------- rcodesign
Step 'rcodesign (puts the entitlements the game needs into the app)'
$Rcs = Join-Path $Deps 'rcodesign\rcodesign.exe'
if (-not (Test-Path $Rcs)) {
    $zip = Join-Path $Deps 'rcodesign.zip'
    Get-File $RcsUrl $zip $RcsSha
    $tmp = Join-Path $Deps 'rcodesign.tmp'
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
    Expand-Archive $zip $tmp -ErrorAction Stop
    New-Item -ItemType Directory -Force (Split-Path $Rcs) | Out-Null
    Move-Item (Get-ChildItem $tmp -Recurse -Filter rcodesign.exe | Select-Object -First 1).FullName $Rcs -ErrorAction Stop
    Remove-Item -Recurse -Force $tmp, $zip
}
Say '  ok'

# ------------------------------------------------------------------------------------- runtime pack
Step 'Runtime pack (the iPad runtime, prebuilt; no game code)'
$PackDir = Join-Path $Deps 'pack'
# a pack fits this setup when the lifter files it was built with are the ones in this folder, and it
# holds the runtime game.json pins (pack_mxwin)
Add-Type -AssemblyName System.IO.Compression.FileSystem
function Test-PackJson([string]$json) {
    try { $j = $json | ConvertFrom-Json } catch { return $false }
    if (-not $j.lifter) { return $false }
    if ($Game.pack_mxwin -and -not ([string]$j.mxwin).StartsWith($Game.pack_mxwin)) { return $false }   # the runtime this release pins
    foreach ($p in $j.lifter.PSObject.Properties) {
        $f = Join-Path $Root $p.Name
        if (-not (Test-Path $f)) { return $false }
        if ((Get-FileHash -Algorithm SHA256 $f).Hash.ToLower() -ne $p.Value) { return $false }
    }
    return $true
}
function Test-PackZip([string]$zip) {
    try {
        $z = [System.IO.Compression.ZipFile]::OpenRead($zip)
        try {
            $e = $z.Entries | Where-Object { $_.FullName -eq 'pack/pack.json' } | Select-Object -First 1
            if (-not $e) { return $false }
            $r = New-Object System.IO.StreamReader($e.Open())
            try { return (Test-PackJson $r.ReadToEnd()) } finally { $r.Close() }
        } finally { $z.Dispose() }
    } catch { return $false }
}
if ($Pack) {
    if ($Pack -like '*.zip') {
        Remove-Item -Recurse -Force $PackDir -ErrorAction SilentlyContinue
        Expand-Archive -Force $Pack $Deps -ErrorAction Stop
    } else { $PackDir = $Pack }
} elseif (-not ((Test-Path (Join-Path $PackDir 'pack.json')) -and
                (Test-PackJson (Get-Content (Join-Path $PackDir 'pack.json') -Raw)))) {
    # none yet, or one from an older version of this setup: the zip next to setup.bat that fits
    $zips = @(Get-ChildItem $Root, (Join-Path $Root 'dist') -Filter 'gow-ipad-pack-*.zip' -ErrorAction SilentlyContinue |
              Sort-Object LastWriteTime -Descending)
    $local = $zips | Where-Object { Test-PackZip $_.FullName } | Select-Object -First 1
    Remove-Item -Recurse -Force $PackDir -ErrorAction SilentlyContinue
    if ($local) {
        Say "  unpacking $($local.Name)"
        Expand-Archive -Force $local.FullName $Deps -ErrorAction Stop
    } elseif ($Game.pack_url) {
        $zip = Join-Path $Deps 'pack.zip'
        Get-File $Game.pack_url $zip $Game.pack_sha256
        Expand-Archive -Force $zip $Deps -ErrorAction Stop
        Remove-Item $zip
    } elseif ($zips) {
        Fail "$($zips[0].Name) is for another version of this setup: download the gow-ipad-pack zip of this release and put it next to setup.bat"
    } else {
        Fail 'no runtime pack: put gow-ipad-pack-*.zip (from the release page) next to setup.bat'
    }
}
$pj = Get-Content (Join-Path $PackDir 'pack.json') -Raw | ConvertFrom-Json
Say "  ok (runtime $($pj.mxwin.Substring(0, 8)))"

# --------------------------------------------------------------------------------------------- game
Step 'Finding God of War'
function Find-Game {
    $roots = @()
    foreach ($k in 'HKCU:\Software\Valve\Steam', 'HKLM:\SOFTWARE\WOW6432Node\Valve\Steam', 'HKLM:\SOFTWARE\Valve\Steam') {
        try {
            $p = Get-ItemProperty $k -ErrorAction Stop
            foreach ($v in $p.SteamPath, $p.InstallPath) { if ($v) { $roots += $v } }
        } catch {}
    }
    $libs = @()
    foreach ($r in $roots | Select-Object -Unique) {
        $libs += $r
        $vdf = Join-Path $r 'steamapps\libraryfolders.vdf'
        if (Test-Path $vdf) {
            foreach ($m in [regex]::Matches((Get-Content $vdf -Raw), '"path"\s+"([^"]+)"')) {
                $libs += $m.Groups[1].Value -replace '\\\\', '\'
            }
        }
    }
    foreach ($l in $libs | Select-Object -Unique) {
        $g = Join-Path $l "steamapps\common\$($Game.steam_folder)"
        if (Test-Path (Join-Path $g $Game.exe)) { return $g }
    }
    return $null
}
if (-not $GamePath) { $GamePath = Find-Game }
if (-not $GamePath) {
    Say '  Steam did not tell where God of War is installed.'
    $GamePath = (Read-Host '  Paste the path of the GodOfWar folder (it holds GoW.exe)').Trim('"', ' ')
}
if (-not (Test-Path (Join-Path $GamePath $Game.exe))) { Fail "$GamePath does not hold $($Game.exe)" }
Say "  $GamePath"
Set-Content -Path (Join-Path $Deps 'game_path.txt') -Value $GamePath -Encoding UTF8   # for copy_to_ipad.bat

# ------------------------------------------------------------------------------------------ signing
if ($P12 -and -not $Profile) { Fail '-P12 needs -Profile (the .mobileprovision made for that certificate)' }
if ($P12 -and -not $P12Password) {
    $sec = Read-Host '  Password of the .p12 file (empty if none)' -AsSecureString
    $P12Password = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
}

# -------------------------------------------------------------------------------------------- build
Step 'Building the app'
$bargs = @('-I', (Join-Path $Root 'tools\build.py'), '--game', $GamePath, '--pack', $PackDir, '--llvm', $Llvm,
          '--rcodesign', $Rcs)
if ($Jobs -gt 0) { $bargs += @('--jobs', $Jobs) }
if ($BundleId) { $bargs += @('--bundle-id', $BundleId) }
if ($P12) { $bargs += @('--p12', $P12, '--p12-password', $P12Password, '--profile', $Profile) }
& $VPy @bargs
if ($LASTEXITCODE -ne 0) { Fail 'the build stopped (see above). Running the setup again continues where it stopped.' }

$ipa = Join-Path $Root "out\$($Game.app_exe).ipa"
$size = [math]::Round(((Get-ChildItem $GamePath -Recurse -File | Measure-Object Length -Sum).Sum / 1GB), 1)
Write-Host ''
Write-Host 'Done.' -ForegroundColor Green
Say "  App: $ipa"
Say ''
Say 'Next (README.md has the details):'
Say '  1. Install the .ipa on the iPad with your signing tool (Sideloadly, AltStore, ...).'
Say "  2. Connect the iPad by USB and run copy_to_ipad.bat: it copies the GodOfWar folder ($size GB) into the app."
Say '  3. Start the app. The first start translates the game''s shaders and takes longer.'
