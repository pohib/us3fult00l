$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
$installerPath = Join-Path $root "scripts/install.ps1"
$tokens = $null
$parseErrors = $null
[System.Management.Automation.Language.Parser]::ParseFile(
    $installerPath,
    [ref]$tokens,
    [ref]$parseErrors
) | Out-Null

if ($parseErrors.Count -gt 0) {
    $parseErrors | Format-List
    throw "Windows installer PowerShell syntax validation failed."
}

$installer = Get-Content -Path $installerPath -Raw
$pattern = '(?s)\$Launcher = @''(.*?)''@'
$match = [regex]::Match($installer, $pattern)
if (-not $match.Success) {
    throw "Windows CMD launcher here-string was not found."
}

$launcher = $match.Groups[1].Value
$required = @(
    "docker compose --progress quiet",
    "up -d --no-deps postgres api worker",
    "run --no-deps --rm cli"
)
foreach ($fragment in $required) {
    if (-not $launcher.Contains($fragment)) {
        throw "Windows launcher is missing required behavior: $fragment"
    }
}

if ($launcher.Contains("--build") -or $launcher.Contains("migrate")) {
    throw "Daily Windows launcher must not rebuild images or run migrations."
}
if (-not $installer.Contains('"Authorization": "Bearer " + os.environ["APTT_API_TOKEN"]')) {
    throw "Windows installer health check must authenticate with the configured API token."
}

$originalLocalAppData = $env:LOCALAPPDATA
$originalPath = $env:PATH
$originalLog = $env:APTT_TEST_DOCKER_LOG
$temp = Join-Path $env:TEMP "APTT Windows Launcher Test $PID"
try {
    $app = Join-Path $temp "APTT\app"
    $fakeBin = Join-Path $temp "fake-bin"
    New-Item -ItemType Directory -Force -Path $app, $fakeBin | Out-Null
    Set-Content -Path (Join-Path $app "compose.yaml") -Value "services: {}" -Encoding ascii
    Set-Content -Path (Join-Path $app ".env") -Value "APTT_TEST=1" -Encoding ascii

    $fakeDocker = @'
@echo off
echo %*>>"%APTT_TEST_DOCKER_LOG%"
echo %* | findstr /I /C:"run --no-deps --rm cli" >nul
if not errorlevel 1 echo CLI_OUTPUT
exit /b 0
'@
    Set-Content -Path (Join-Path $fakeBin "docker.cmd") -Value $fakeDocker -Encoding ascii
    $launcherPath = Join-Path $temp "aptt.cmd"
    Set-Content -Path $launcherPath -Value ("@echo off" + [Environment]::NewLine + $launcher) -Encoding ascii

    $env:LOCALAPPDATA = $temp
    $env:APTT_TEST_DOCKER_LOG = Join-Path $temp "docker.log"
    $env:PATH = "$fakeBin;$originalPath"

    $helpCommand = '"' + $launcherPath + '" tools list --help'
    $helpOutput = & $env:ComSpec /d /c $helpCommand 2>&1
    if ($LASTEXITCODE -ne 0) { throw "Windows subcommand help launcher invocation failed." }
    $helpLog = Get-Content -Path $env:APTT_TEST_DOCKER_LOG -Raw
    if ($helpLog -match '(?i)\sup\s') { throw "Windows help unexpectedly started application services." }
    if ($helpLog -notmatch 'run --no-deps --rm cli tools list --help') {
        throw "Windows help did not invoke the CLI with the original arguments."
    }

    Clear-Content -Path $env:APTT_TEST_DOCKER_LOG
    $normalCommand = '"' + $launcherPath + '" tools list'
    $normalOutput = & $env:ComSpec /d /c $normalCommand 2>&1
    if ($LASTEXITCODE -ne 0) { throw "Windows normal CLI launcher invocation failed." }
    $normalLog = Get-Content -Path $env:APTT_TEST_DOCKER_LOG -Raw
    if ($normalLog -notmatch 'up -d --no-deps postgres api worker') {
        throw "Windows normal command did not quietly ensure runtime services."
    }
    if ($normalLog -notmatch 'run --no-deps --rm cli tools list') {
        throw "Windows normal command did not invoke the CLI."
    }
    if ($normalLog -match '(?i)--build|migrate') {
        throw "Windows normal command attempted a build or migration."
    }
    if (($normalOutput -join " ") -notmatch "CLI_OUTPUT") {
        throw "Windows launcher did not preserve CLI output."
    }
}
finally {
    $env:LOCALAPPDATA = $originalLocalAppData
    $env:PATH = $originalPath
    $env:APTT_TEST_DOCKER_LOG = $originalLog
    if (Test-Path $temp) { Remove-Item -Path $temp -Recurse -Force }
}

Write-Host "Windows installer syntax and launcher behavior tests passed."
