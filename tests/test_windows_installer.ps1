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

if (-not $installer.Contains('git clone --filter=blob:none --depth 1 --sparse')) {
    throw "Windows installer must use a shallow sparse clone."
}
if (-not $installer.Contains('git -C $App sparse-checkout set --no-cone @runtimePaths')) {
    throw "Windows installer must configure a non-cone runtime-only sparse checkout."
}
foreach ($path in @("'/assets/'", "'/knowledge-base/'", "'/migrations/'", "'/scripts/'", "'/src/'")) {
    if (-not $installer.Contains($path)) {
        throw "Windows runtime checkout is missing required path pattern: $path"
    }
}
if ($installer.Contains("'/tests/'") -or $installer.Contains("'/docs/'")) {
    throw "Windows runtime checkout must not include tests or contributor documentation."
}
if (-not $installer.Contains('if ($createdCheckout)')) {
    throw "Windows installer must clean up a newly-created checkout after sparse setup failure."
}

Write-Host "Windows installer syntax and launcher contract tests passed."
