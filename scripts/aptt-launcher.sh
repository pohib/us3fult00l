#!/usr/bin/env bash
set -Eeuo pipefail

SOURCE="\${BASH_SOURCE[0]}"
while [ -h "$SOURCE" ]; do
  SOURCE_DIR="$(cd -P -- "$(dirname "$SOURCE")" >/dev/null 2>&1 && pwd)"
  LINK_TARGET="$(readlink "$SOURCE")"
  if [[ "$LINK_TARGET" == /* ]]; then SOURCE="$LINK_TARGET"; else SOURCE="$SOURCE_DIR/$LINK_TARGET"; fi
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

ensure_runtime() {
  compose up -d --no-deps postgres api worker >/dev/null 2>&1
}

run_interactive() {
  local mode="$1" status=0
  shift
  ensure_runtime
  while true; do
    set +e
    compose exec --interactive --tty api aptt "$mode" "$@"
    status=$?
    set -e
    if [[ "$mode" == "shell" && "$status" -eq 42 ]]; then
      bash "$APP/scripts/update.sh"
      ensure_runtime
      continue
    fi
    return "$status"
  done
}

if [[ "\${1:-}" == "info" || "\${1:-}" == "--version" ]]; then
  compose run --no-deps --rm cli "$@"
  exit $?
fi

if (($# == 0)); then
  if [[ -t 0 && -t 1 ]]; then
    ensure_runtime
    while true; do
      set +e
      compose exec --interactive --tty api aptt
      status=$?
      set -e
      if [[ "$status" -eq 42 ]]; then
        bash "$APP/scripts/update.sh"
        ensure_runtime
        continue
      fi
      exit "$status"
    done
  elif tty -s 2>/dev/null && exec 2>/dev/null 3<>/dev/tty; then
    ensure_runtime
    while true; do
      set +e
      compose exec --interactive --tty api aptt <&3 >&3
      status=$?
      set -e
      if [[ "$status" -eq 42 ]]; then
        bash "$APP/scripts/update.sh"
        ensure_runtime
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

if [[ "\${1:-}" == "shell" || "\${1:-}" == "tui" ]]; then
  mode="$1"
  shift
  [[ -t 0 && -t 1 ]] || die "The $mode interface requires an interactive terminal."
  run_interactive "$mode" "$@"
  exit $?
fi

if [[ "\${1:-}" == "kb" ]]; then
  if command -v python3 >/dev/null 2>&1; then
    exec python3 "$APP/scripts/aptt-kb.py" "$@"
  fi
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

ensure_runtime
compose exec -T api aptt "$@"
