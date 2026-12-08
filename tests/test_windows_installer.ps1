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
    "run --no-deps --rm cli",
    "run --no-deps --rm --interactive --tty -e APTT_INTERACTIVE=1 cli"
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

Write-Host "Windows installer syntax and launcher contract tests passed."
