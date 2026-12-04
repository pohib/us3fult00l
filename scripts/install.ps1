$ErrorActionPreference = "Stop"

$RepoUrl = "https://github.com/pohib/us3fult00l.git"
$Root = Join-Path $env:LOCALAPPDATA "APTT"
$App = Join-Path $Root "app"
$Bin = Join-Path $Root "bin"
$EnvFile = Join-Path $App ".env"

if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    throw "Git is required. Install Git for Windows and run this installer again."
}
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw "Docker Desktop is required for the container-backed APTT launcher. Install Docker Desktop and rerun this installer."
}
docker compose version *> $null
if ($LASTEXITCODE -ne 0) {
    throw "Docker Compose v2 is missing. Update or reinstall Docker Desktop, then verify with: docker compose version"
}
docker info *> $null
if ($LASTEXITCODE -ne 0) {
    throw "Docker Desktop is installed but its engine is not running. Start Docker Desktop and retry."
}

New-Item -ItemType Directory -Force -Path $Root, $Bin | Out-Null
if (-not (Test-Path (Join-Path $App ".git"))) {
    if (Test-Path $App) { Remove-Item -Recurse -Force $App }
    git clone $RepoUrl $App
    if ($LASTEXITCODE -ne 0) { throw "Unable to clone APTT repository." }
} else {
    git -C $App pull --ff-only
    if ($LASTEXITCODE -ne 0) { throw "Unable to update existing APTT checkout." }
}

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
if "%~1"=="-h" goto show_help
if "%~1"=="--help" goto show_help
docker compose -f "%APPT_ROOT%\compose.yaml" --project-directory "%APPT_ROOT%" up --build -d postgres api worker
if errorlevel 1 exit /b %errorlevel%
docker compose -f "%APPT_ROOT%\compose.yaml" --project-directory "%APPT_ROOT%" run --rm cli %*
exit /b %errorlevel%
:show_help
docker compose -f "%APPT_ROOT%\compose.yaml" --project-directory "%APPT_ROOT%" run --build --no-deps --rm cli %*
exit /b %errorlevel%
'@
Set-Content -Path (Join-Path $Bin "aptt.cmd") -Value $Launcher -Encoding ascii

$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
$paths = @($userPath -split ";" | Where-Object { $_ })
if ($paths -notcontains $Bin) {
    [Environment]::SetEnvironmentVariable("Path", (($paths + $Bin) -join ";"), "User")
}
$env:Path = "$Bin;$env:Path"

Write-Host "APTT installed. Open a new terminal and run: aptt --help" -ForegroundColor Green
Write-Host "The first invocation builds the images and starts PostgreSQL, API and Worker."
