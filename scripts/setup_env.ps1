# Automated TrustLens bootstrap & dependency downloader for Windows 10/11.
# Checks/installs Python >= 3.11, venv, pip/setuptools/wheel, project requirements,
# and verifies core offline imports + file picker readiness.

param(
    [switch]$IncludeDev,
    [switch]$DownloadOnly,
    [switch]$Offline,
    [switch]$SkipBaseline
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$VenvDir = Join-Path $RepoRoot ".venv"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"
$WheelhouseDir = Join-Path $RepoRoot "dist\wheelhouse"
$ReqFile = if ($IncludeDev) {
    Join-Path $RepoRoot "requirements-dev.txt"
} else {
    Join-Path $RepoRoot "requirements.txt"
}

function Find-Python311Plus {
    $candidates = @()

    $pyLauncher = Get-Command py -ErrorAction SilentlyContinue
    if ($pyLauncher) {
        foreach ($verFlag in @("-3.14", "-3.13", "-3.12", "-3.11", "-3")) {
            try {
                $exe = & $pyLauncher.Source $verFlag -c "import sys; print(sys.executable)" 2>$null
                if ($LASTEXITCODE -eq 0 -and $exe -and (Test-Path $exe.Trim())) {
                    $candidates += $exe.Trim()
                }
            } catch {
            }
        }
    }

    foreach ($cmdName in @("python", "python3")) {
        $cmd = Get-Command $cmdName -ErrorAction SilentlyContinue
        if ($cmd -and $cmd.Source) {
            $candidates += $cmd.Source
        }
    }

    $localPyRoot = Join-Path $env:LocalAppData "Programs\Python"
    if (Test-Path $localPyRoot) {
        Get-ChildItem -Path $localPyRoot -Directory -Filter "Python3*" -ErrorAction SilentlyContinue |
            Sort-Object Name -Descending |
            ForEach-Object {
                $p = Join-Path $_.FullName "python.exe"
                if (Test-Path $p) { $candidates += $p }
            }
    }

    foreach ($exe in ($candidates | Select-Object -Unique)) {
        try {
            $verOk = & $exe -c "import sys; print(int(sys.version_info >= (3, 11)))" 2>$null
            if ($LASTEXITCODE -eq 0 -and $verOk -and $verOk.Trim() -eq "1") {
                return $exe
            }
        } catch {
        }
    }
    return $null
}

Write-Host "[1/5] Checking Python 3.11+ installation..."
$SystemPython = Find-Python311Plus

if (-not $SystemPython) {
    $winget = Get-Command winget -ErrorAction SilentlyContinue
    if ($winget) {
        Write-Host "Python 3.11+ not found. Attempting auto-download via winget (Python 3.12)..."
        & $winget.Source install -e --id Python.Python.3.12 --scope user --accept-package-agreements --accept-source-agreements
        if ($LASTEXITCODE -eq 0) {
            $SystemPython = Find-Python311Plus
        }
    }
}

if (-not $SystemPython) {
    throw "Python 3.11 or newer is required and could not be auto-installed. Please install Python 3.11+ from https://www.python.org/downloads/windows/ (check 'Add python.exe to PATH') and re-run Setup_TrustLens.bat."
}

$PyVer = (& $SystemPython -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}')").Trim()
Write-Host "Using Python $PyVer at: $SystemPython"

if ($DownloadOnly) {
    Write-Host "[2/5] Downloading all packages into offline wheelhouse: $WheelhouseDir ..."
    New-Item -ItemType Directory -Force -Path $WheelhouseDir | Out-Null
    & $SystemPython -m ensurepip --upgrade 2>$null | Out-Null
    & $SystemPython -m pip download -r $ReqFile -d $WheelhouseDir
    if ($LASTEXITCODE -ne 0) { throw "Failed to download requirements into $WheelhouseDir." }
    & $SystemPython -m pip wheel --no-deps --wheel-dir $WheelhouseDir $RepoRoot
    if ($LASTEXITCODE -ne 0) { throw "Failed to build TrustLens package wheel." }
    Write-Host "Offline wheelhouse download complete: $WheelhouseDir"
    exit 0
}

Write-Host "[2/5] Creating virtual environment (.venv)..."
if (-not (Test-Path $VenvPython)) {
    & $SystemPython -m venv $VenvDir
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $VenvPython)) {
        throw "Failed to create virtual environment at $VenvDir."
    }
}

Write-Host "[3/5] Bootstrapping pip and build tooling inside .venv..."
& $VenvPython -m pip --version 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) {
    & $VenvPython -m ensurepip --upgrade
    if ($LASTEXITCODE -ne 0) { throw "Failed to bootstrap pip with ensurepip." }
}

$HasLocalWheelhouse = (Test-Path $WheelhouseDir) -and (
    (Get-ChildItem -Path $WheelhouseDir -Filter "*.whl" -ErrorAction SilentlyContinue).Count -gt 0
)

if ($Offline -or ($HasLocalWheelhouse -and -not $IncludeDev)) {
    if (-not $HasLocalWheelhouse) {
        throw "Offline setup requested, but $WheelhouseDir does not contain any wheel files."
    }
    Write-Host "[4/5] Installing packages offline from $WheelhouseDir ..."
    & $VenvPython -m pip install --no-index --find-links="$WheelhouseDir" -r $ReqFile
    if ($LASTEXITCODE -ne 0) { throw "Offline dependency installation failed." }
    & $VenvPython -m pip install --no-index --no-deps --no-build-isolation -e $RepoRoot
    if ($LASTEXITCODE -ne 0) { throw "Offline editable package registration failed." }
} else {
    Write-Host "[4/5] Downloading and installing TrustLens dependencies from $ReqFile ..."
    & $VenvPython -m pip install --upgrade pip setuptools wheel
    if ($LASTEXITCODE -ne 0) { throw "Failed to upgrade pip/setuptools/wheel." }
    & $VenvPython -m pip install -r $ReqFile
    if ($LASTEXITCODE -ne 0) { throw "Failed to install dependencies from $ReqFile." }
    & $VenvPython -m pip install --no-deps --no-build-isolation -e $RepoRoot
    if ($LASTEXITCODE -ne 0) { throw "Failed to register local TrustLens package." }
}

Write-Host "[5/5] Verifying core imports, file picker, and offline baseline..."
& $VenvPython -c "import cryptography, fastapi, oletools, pefile, psutil, pydantic, pypdf, yaml, uvicorn, yara_x, tkinter, trustlens; print('OK: all core packages and UI dialog support verified.')"
if ($LASTEXITCODE -ne 0) {
    throw "Environment verification failed after installation."
}

$BaselineDb = Join-Path $RepoRoot "data\catalog\known_good.sqlite"
$BaselineScript = Join-Path $RepoRoot "scripts\build_baseline.py"
if (-not $SkipBaseline -and -not (Test-Path $BaselineDb) -and (Test-Path $BaselineScript)) {
    Write-Host "Initializing fast local known-good OS baseline (read-only hash index)..."
    & $VenvPython $BaselineScript --output $BaselineDb --max-files 200
}

Write-Host ""
Write-Host "TrustLens environment setup complete! Double-click Start_TrustLens.bat to launch."
