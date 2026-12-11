# Build an offline Python wheelhouse in dist/wheelhouse for air-gapped installation.
# Run this on a connected build machine, then copy dist/wheelhouse to the offline workstation.

param(
    [switch]$RuntimeOnly
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$PythonExe = Join-Path $RepoRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $PythonExe)) {
    $PythonExe = "python"
}

$OutDir = Join-Path $RepoRoot "dist\wheelhouse"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$ReqFile = if ($RuntimeOnly) {
    Join-Path $RepoRoot "requirements.txt"
} else {
    Join-Path $RepoRoot "requirements-dev.txt"
}

Write-Host "Downloading all pinned dependencies from $ReqFile into $OutDir ..."
& $PythonExe -m pip download -r $ReqFile -d $OutDir
if ($LASTEXITCODE -ne 0) { throw "Failed to download requirements into $OutDir" }

Write-Host "Downloading build tooling (setuptools, wheel) and packaging TrustLens wheel..."
& $PythonExe -m pip download setuptools wheel -d $OutDir
if ($LASTEXITCODE -ne 0) { throw "Failed to download build tooling into $OutDir" }

& $PythonExe -m pip wheel --no-deps --no-build-isolation --wheel-dir $OutDir $RepoRoot
if ($LASTEXITCODE -ne 0) { throw "Failed to build TrustLens package wheel" }

Write-Host "Offline wheelhouse ready. Install on an offline Windows machine with:"
Write-Host "  .\scripts\setup_env.ps1 -Offline"
