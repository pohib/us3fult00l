$ErrorActionPreference = "Stop"

$RepoUrl = "https://github.com/pohib/us3fult00l.git"
$Root = Join-Path $env:LOCALAPPDATA "APTT"
$App = Join-Path $Root "app"
$Bin = Join-Path $Root "bin"
$EnvFile = Join-Path $App ".env"
$LauncherPath = Join-Path $Bin "aptt.cmd"

function Test-Command([string]$Name) {
    return [bool](Get-Command $Name -ErrorAction SilentlyContinue)
}

if (-not (Test-Command "winget")) {
    throw "Windows Package Manager (winget) is required for automatic dependency installation. Update App Installer from Microsoft Store and rerun."
}

if (-not (Test-Command "git")) {
    Write-Host "[APTT] Installing Git for Windows..."
    winget install --id Git.Git --exact --silent --accept-package-agreements --accept-source-agreements
    if ($LASTEXITCODE -ne 0) { throw "Git installation failed. Install Git for Windows and rerun." }
    $env:Path = "$env:ProgramFiles\Git\cmd;$env:Path"
}

$dockerDesktop = Join-Path $env:ProgramFiles "Docker\Docker\Docker Desktop.exe"
if (-not (Test-Path $dockerDesktop)) {
    Write-Host "[APTT] Installing Docker Desktop..."
    winget install --id Docker.DockerDesktop --exact --silent --accept-package-agreements --accept-source-agreements
    if ($LASTEXITCODE -ne 0) { throw "Docker Desktop installation failed. Rerun PowerShell as Administrator if the installer requests elevation." }
}
$dockerCli = Join-Path $env:ProgramFiles "Docker\Docker\resources\bin"
if (Test-Path $dockerCli) { $env:Path = "$dockerCli;$env:Path" }

if (-not (Test-Command "docker")) {
    throw "Docker CLI is still unavailable. Restart PowerShell after Docker Desktop installation, then rerun this installer."
}

docker compose version *> $null
if ($LASTEXITCODE -ne 0) {
    throw "Docker Compose v2 is unavailable after Docker Desktop installation. Restart PowerShell and rerun."
}
if (Test-Path $dockerDesktop) {
    $running = Get-Process "Docker Desktop" -ErrorAction SilentlyContinue
    if (-not $running) { Start-Process $dockerDesktop }
}

Write-Host "[APTT] Waiting for Docker Desktop engine..."
$engineReady = $false
for ($attempt = 0; $attempt -lt 180; $attempt++) {
    docker info *> $null
    if ($LASTEXITCODE -eq 0) { $engineReady = $true; break }
    Start-Sleep -Seconds 2
}
if (-not $engineReady) {
    throw "Docker Desktop engine did not become ready. Complete Docker Desktop/WSL2 first-run setup or restart Windows, then rerun."
}

New-Item -ItemType Directory -Force -Path $Root, $Bin | Out-Null
$createdCheckout = $false
if (-not (Test-Path (Join-Path $App ".git"))) {
    if (Test-Path $App) { throw "The APTT directory exists but is not a Git checkout: $App" }
    Write-Host "[APTT] Downloading the APTT runtime files..."
    git clone --filter=blob:none --depth 1 --sparse $RepoUrl $App
    if ($LASTEXITCODE -ne 0) {
        if (Test-Path $App) { Remove-Item -LiteralPath $App -Recurse -Force }
        throw "Unable to clone APTT repository."
    }
    $createdCheckout = $true
}

# Keep the installed checkout lean: root runtime files plus only the directories
# required to build and run APTT. Tests, CI, fuzz corpora and contributor docs
# remain available in the GitHub repository, not in end-user installations.
$runtimePaths = @(
    '/*',
    '!/*/',
    '/assets/',
    '/knowledge-base/',
    '/migrations/',
    '/scripts/',
    '/src/'
)
git -C $App sparse-checkout set --no-cone @runtimePaths
if ($LASTEXITCODE -ne 0) {
    if ($createdCheckout) {
        Remove-Item -LiteralPath $App -Recurse -Force
    }
    throw "Unable to prepare the APTT runtime-only checkout."
}

if (-not $createdCheckout) {
    Write-Host "[APTT] Updating the existing APTT checkout..."
    git -C $App pull --ff-only
    if ($LASTEXITCODE -ne 0) { throw "Unable to update existing APTT checkout. Resolve local changes first." }
    # Re-apply after pull so newly introduced runtime directories are handled
    # by the same allow-list on every install/update run.
    git -C $App sparse-checkout set --no-cone @runtimePaths
    if ($LASTEXITCODE -ne 0) { throw "Unable to refresh the APTT runtime-only checkout." }
}
Write-Host "[APTT] Checkout: $(git -C $App rev-parse --short HEAD)"

if (-not (Test-Path $EnvFile)) {
    $secretBytes = New-Object byte[] 32
    $tokenBytes = New-Object byte[] 32
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($secretBytes)
        $rng.GetBytes($tokenBytes)
    } finally {
        $rng.Dispose()
    }
    $secret = [BitConverter]::ToString($secretBytes).Replace("-", "").ToLowerInvariant()
    $token = [BitConverter]::ToString($tokenBytes).Replace("-", "").ToLowerInvariant()
    $envContent = @"
POSTGRES_DB=aptt
POSTGRES_USER=aptt
POSTGRES_PASSWORD=$secret
APTT_API_TOKEN=$token
APTT_PORT=8765
APTT_WORKER_CONCURRENCY=1
"@
    Set-Content -Path $EnvFile -Value $envContent -Encoding ascii
}

New-Item -ItemType Directory -Force -Path (Join-Path $App "input"), (Join-Path $App "data") | Out-Null

$Launcher = @'
@echo off
setlocal
set "APPT_ROOT=%LOCALAPPDATA%\APTT\app"
if not exist "%APPT_ROOT%\compose.yaml" (
  echo APTT installation is missing. Run the installer again. 1>&2
  exit /b 1
)
set "APPT_COMPOSE=docker compose --progress quiet --env-file "%APPT_ROOT%\.env" -f "%APPT_ROOT%\compose.yaml" --project-directory "%APPT_ROOT%"
if /I "%~1"=="kb" goto run_kb
if "%~1"=="" goto interactive_workspace
:scan_help_flags
if "%~1"=="" goto run_command
if /I "%~1"=="--help" goto show_help
if /I "%~1"=="-h" goto show_help
shift
goto scan_help_flags
:run_command
%APPT_COMPOSE% up -d --no-deps postgres api worker >nul 2>&1
if errorlevel 1 exit /b %errorlevel%
%APPT_COMPOSE% run --no-deps --rm cli %*
exit /b %errorlevel%
:run_kb
py -3 --version >nul 2>nul
if not errorlevel 1 (
  py -3 "%APPT_ROOT%\scripts\aptt-kb.py" %*
  exit /b %errorlevel%
)
%APPT_COMPOSE% run --no-deps --rm cli %*
exit /b %errorlevel%
:interactive_workspace
%APPT_COMPOSE% run --no-deps --rm --interactive --tty -e APTT_INTERACTIVE=1 cli
exit /b %errorlevel%
:show_help
%APPT_COMPOSE% run --no-deps --rm cli %*
exit /b %errorlevel%
'@
Set-Content -Path $LauncherPath -Value $Launcher -Encoding ascii

$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
$paths = @($userPath -split ";" | Where-Object { $_ })
if ($paths -notcontains $Bin) {
    [Environment]::SetEnvironmentVariable("Path", (($paths + $Bin) -join ";"), "User")
}
$env:Path = "$Bin;$env:Path"

Write-Host "[APTT] Building images, applying migrations, and starting services..."
docker compose --env-file $EnvFile -f (Join-Path $App "compose.yaml") --project-directory $App up --build -d postgres api worker
if ($LASTEXITCODE -ne 0) { throw "APTT services failed to start. Inspect with docker compose logs." }

Write-Host "[APTT] Waiting for API health check..."
$healthy = $false
for ($attempt = 0; $attempt -lt 90; $attempt++) {
    try {
        $healthCode = 'import os, urllib.request; request = urllib.request.Request("http://127.0.0.1:8765/health", headers={"Authorization": "Bearer " + os.environ["APTT_API_TOKEN"]}); urllib.request.urlopen(request, timeout=3)'
        docker compose --progress quiet --env-file $EnvFile -f (Join-Path $App "compose.yaml") --project-directory $App exec -T api python -c $healthCode *> $null
        if ($LASTEXITCODE -eq 0) { $healthy = $true; break }
    } catch { }
    Start-Sleep -Seconds 2
}
if (-not $healthy) {
    docker compose --env-file $EnvFile -f (Join-Path $App "compose.yaml") --project-directory $App logs --tail=100 postgres migrate api worker
    throw "APTT API did not become healthy. Service logs are shown above."
}

Write-Host "[APTT] Checking CLI..."
docker compose --progress quiet --env-file $EnvFile -f (Join-Path $App "compose.yaml") --project-directory $App run --no-deps --rm cli --help *> $null
if ($LASTEXITCODE -ne 0) { throw "APTT CLI smoke test failed." }

Write-Host "[APTT] Installation completed. Open a new terminal or run: aptt --help" -ForegroundColor Green
Write-Host "[APTT] Try: aptt tools list"
