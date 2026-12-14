#!/usr/bin/env bash
set -Eeuo pipefail

# Resolve the installed launcher symlink without relying on GNU readlink -f
# (which is not available on the default macOS toolchain).
SOURCE="${BASH_SOURCE[0]}"
while [ -h "$SOURCE" ]; do
  SOURCE_DIR="$(cd -P -- "$(dirname "$SOURCE")" >/dev/null 2>&1 && pwd)"
  LINK_TARGET="$(readlink "$SOURCE")"
  if [[ "$LINK_TARGET" == /* ]]; then
    SOURCE="$LINK_TARGET"
  else
    SOURCE="$SOURCE_DIR/$LINK_TARGET"
  fi
done
APP="$(cd -P -- "$(dirname "$SOURCE")/.." >/dev/null 2>&1 && pwd)"
ENV_FILE="$APP/.env"

die() {
  printf '[APTT] ERROR: %s\n' "$*" >&2
  exit 1
}

docker_cli() {
  if docker info >/dev/null 2>&1; then
    docker "$@"
  elif [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
    sudo docker "$@"
  else
    die "Docker daemon is unavailable. Start Docker and verify that this user can access it."
  fi
}

compose() {
  docker_cli compose --progress quiet --env-file "$ENV_FILE" -f "$APP/compose.yaml" --project-directory "$APP" "$@"
}

# Informational commands never need the API, Worker or database services.
if [[ "${1:-}" == "info" || "${1:-}" == "--version" ]]; then
  compose run --no-deps --rm cli "$@"
  exit $?
fi

# Help is local CLI functionality and must never start application services.
if (($# == 0)); then
  if [[ -t 0 && -t 1 ]]; then
    while true; do
      set +e
      compose run --no-deps --rm --interactive --tty -e APTT_INTERACTIVE=1 cli
      status=$?
      set -e
      if [[ "$status" -eq 42 ]]; then
        bash "$APP/scripts/update.sh"
        continue
      fi
      exit "$status"
    done
  elif exec 3<>/dev/tty 2>/dev/null; then
    while true; do
      set +e
      compose run --no-deps --rm --interactive --tty -e APTT_INTERACTIVE=1 cli <&3 >&3
      status=$?
      set -e
      if [[ "$status" -eq 42 ]]; then
        bash "$APP/scripts/update.sh"
        continue
      fi
      exec 3>&-
      exit "$status"
    done
  else
    compose run --no-deps --rm cli
    exit $?
  fi
fi

# Interactive entry points need an explicit terminal allocation. The shell's
# update command returns a sentinel status so this host-side launcher can run
# the exact same update.sh workflow against the real Git checkout.
if [[ "${1:-}" == "shell" || "${1:-}" == "tui" ]]; then
  mode="$1"
  shift
  if [[ ! -t 0 || ! -t 1 ]]; then
    die "The $mode interface requires an interactive terminal."
  fi
  if [[ "$mode" == "shell" ]]; then
    while true; do
      set +e
      compose run --no-deps --rm --interactive --tty -e APTT_INTERACTIVE=1 cli shell "$@"
      status=$?
      set -e
      if [[ "$status" -eq 42 ]]; then
        bash "$APP/scripts/update.sh"
        continue
      fi
      exit "$status"
    done
  fi
  compose run --no-deps --rm --interactive --tty -e APTT_INTERACTIVE=1 cli tui "$@"
  exit $?
fi

# KB commands use the host's Python standard library and local Markdown corpus.
# They do not start Docker, PostgreSQL, the API, or the Worker.
if [[ "${1:-}" == "kb" ]]; then
  if command -v python3 >/dev/null 2>&1; then
    exec python3 "$APP/scripts/aptt-kb.py" "$@"
  fi
  # Container fallback remains one-shot and does not start application services.
  compose run --no-deps --rm cli "$@"
  exit $?
fi
for arg in "$@"; do
  if [[ "$arg" == "-h" || "$arg" == "--help" ]]; then
    if compose ps --status running -q api 2>/dev/null | grep -q .; then
      compose exec -T api aptt "$@"
    else
      compose run --no-deps --rm cli "$@"
    fi
    exit $?
  fi
done

# Images and schema are provisioned by the installer/update process. Do not
# rebuild or rerun the one-shot migration container for every CLI invocation.
# Keep Compose's lifecycle summary out of normal CLI output, but preserve stderr.
compose up -d --no-deps postgres api worker >/dev/null 2>&1
compose run --no-deps --rm cli "$@"
