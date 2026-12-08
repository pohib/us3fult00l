#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
LINUX_INSTALLER="$ROOT/scripts/install.sh"
WINDOWS_INSTALLER="$ROOT/scripts/install.ps1"

bash -n "$LINUX_INSTALLER"
bash -n "$ROOT/scripts/update.sh"
bash -n "$ROOT/scripts/aptt-launcher.sh"

grep -Fq '"Authorization": "Bearer " + os.environ["APTT_API_TOKEN"]' "$LINUX_INSTALLER"
grep -Fq 'compose run --no-deps --rm cli --help' "$LINUX_INSTALLER"
! grep -Fq 'compose run --build' "$LINUX_INSTALLER"
! grep -Fq 'pull --ff-only' "$LINUX_INSTALLER"
grep -Fq 'install.sh does not pull source updates' "$LINUX_INSTALLER"
grep -Fq 'pull --ff-only' "$ROOT/scripts/update.sh"
grep -Fq 'APTT_APP_DIR="$app" bash "$app/scripts/install.sh"' "$ROOT/scripts/update.sh"
grep -Fq 'APTT_INTERACTIVE=1' "$ROOT/scripts/aptt-launcher.sh"

WINDOWS_LAUNCHER="$(sed -n "/^\$Launcher = @'/,/^'@$/p" "$WINDOWS_INSTALLER")"
test -n "$WINDOWS_LAUNCHER"
grep -Fq 'docker compose --progress quiet' <<< "$WINDOWS_LAUNCHER"
grep -Fq 'up -d --no-deps postgres api worker >nul 2>&1' <<< "$WINDOWS_LAUNCHER"
grep -Fq 'run --no-deps --rm cli' <<< "$WINDOWS_LAUNCHER"
grep -Fq 'run --no-deps --rm --interactive --tty -e APTT_INTERACTIVE=1 cli' <<< "$WINDOWS_LAUNCHER"
! grep -Fq -- '--build' <<< "$WINDOWS_LAUNCHER"
! grep -Fq 'migrate' <<< "$WINDOWS_LAUNCHER"
grep -Fq '"Authorization": "Bearer " + os.environ["APTT_API_TOKEN"]' "$WINDOWS_INSTALLER"
grep -Fq 'exec -T api python -c $healthCode' "$WINDOWS_INSTALLER"

printf 'Installer contract tests passed.\n'
