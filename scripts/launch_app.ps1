# Launch TrustLens strictly on 127.0.0.1 with a random per-session token
# and open Microsoft Edge in frameless --app mode.

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$PythonExe = Join-Path $RepoRoot ".venv\Scripts\python.exe"

if (-not (Test-Path $PythonExe)) {
    $SetupScript = Join-Path $PSScriptRoot "setup_env.ps1"
    if (Test-Path $SetupScript) {
        Write-Host "Local .venv not found. Running automatic TrustLens environment setup..."
        & $SetupScript
    }
}

if (-not (Test-Path $PythonExe)) {
    $PythonExe = "python"
}

# Pick an available loopback TCP port on 127.0.0.1
$Listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
$Listener.Start()
$Port = ($Listener.LocalEndpoint).Port
$Listener.Stop()

# Generate a cryptographically random 32-byte URL-safe session token
$Bytes = New-Object byte[] 32
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($Bytes)
$Token = [Convert]::ToBase64String($Bytes).Replace("+", "-").Replace("/", "_").TrimEnd("=")

$env:TRUSTLENS_HOST = "127.0.0.1"
$env:TRUSTLENS_PORT = "$Port"
$env:TRUSTLENS_SESSION_TOKEN = $Token

$Url = "http://127.0.0.1:$Port/#token=$Token"
Write-Host "Starting TrustLens on http://127.0.0.1:$Port (strict loopback only)..."

$EdgePath = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
if (-not (Test-Path $EdgePath)) {
    $EdgePath = "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe"
}

$ServerProc = Start-Process -FilePath $PythonExe -ArgumentList "-m", "trustlens.api.main" -WorkingDirectory $RepoRoot -PassThru -NoNewWindow
Start-Sleep -Seconds 2

if (Test-Path $EdgePath) {
    Start-Process -FilePath $EdgePath -ArgumentList "--app=$Url", "--new-window" | Out-Null
} else {
    Write-Host "Microsoft Edge not found; open this URL manually: $Url"
}

Wait-Process -Id $ServerProc.Id
