#!/usr/bin/env bash
set -Eeuo pipefail
trap 'printf "CLI launcher test failed at line %s\\n" "$LINENO" >&2' ERR

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

APP="$TMP/app"
mkdir -p "$APP/bin" "$APP/fake-bin" "$APP/scripts"
: > "$APP/.env"
: > "$APP/compose.yaml"
cp "$REPO_ROOT/scripts/aptt-launcher.sh" "$APP/bin/aptt"
cp "$REPO_ROOT/scripts/aptt-kb.py" "$APP/scripts/aptt-kb.py"
chmod +x "$APP/bin/aptt"
ln -s "$APP/bin/aptt" "$TMP/aptt"

export APTT_TEST_DOCKER_LOG="$TMP/docker.log"
export APTT_TEST_PYTHON_LOG="$TMP/python.log"
cat > "$APP/fake-bin/docker" <<'DOCKER'
#!/usr/bin/env bash
set -Eeuo pipefail
printf '%s\n' "$*" >> "$APTT_TEST_DOCKER_LOG"
if [[ "${1:-}" == "info" ]]; then
  exit 0
fi
if [[ "${1:-}" == "compose" && "$*" == *" up -d --no-deps postgres api worker"* ]]; then
  printf 'COMPOSE_CONTAINER_SUMMARY\n'
  printf 'COMPOSE_CONTAINER_SUMMARY_STDERR\n' >&2
elif [[ "${1:-}" == "compose" && "$*" == *" run "* && "$*" == *" cli"* ]]; then
  if [[ "$*" != *"--progress quiet"* ]]; then
    printf 'COMPOSE_CONTAINER_SUMMARY\n'
  fi
  printf 'CLI_OUTPUT\n'
elif [[ "${1:-}" == "compose" && "$*" == *" exec "* && "$*" == *" api aptt"* ]]; then
  printf 'CLI_OUTPUT\n'
fi
DOCKER
chmod +x "$APP/fake-bin/docker"
cat > "$APP/fake-bin/python3" <<'PYTHON'
#!/usr/bin/env bash
set -Eeuo pipefail
printf '%s\n' "$*" >> "$APTT_TEST_PYTHON_LOG"
printf 'KB_NATIVE_OUTPUT\n'
PYTHON
chmod +x "$APP/fake-bin/python3"
export PATH="$APP/fake-bin:$PATH"

# Bare help and subcommand help must not start infrastructure or trigger a build.
: > "$APTT_TEST_DOCKER_LOG"
HELP_OUTPUT="$("$TMP/aptt")"
grep -q 'CLI_OUTPUT' <<< "$HELP_OUTPUT"
! grep -q ' up ' "$APTT_TEST_DOCKER_LOG"
! grep -q -- '--build' "$APTT_TEST_DOCKER_LOG"
if [[ ! -t 0 && ! -t 1 ]]; then
  # A non-interactive process without a controlling terminal must stay
  # non-interactive; it must never try to open /dev/tty or force Docker -t.
  ! grep -q -- '--interactive' "$APTT_TEST_DOCKER_LOG"
  ! grep -q -- '--tty' "$APTT_TEST_DOCKER_LOG"
  ! grep -q 'APTT_INTERACTIVE=1' "$APTT_TEST_DOCKER_LOG"
fi

# When called from a terminal, bare aptt must pass a TTY into the container.
if command -v script >/dev/null 2>&1; then
  : > "$APTT_TEST_DOCKER_LOG"
  script -q -e -c "$TMP/aptt" "$TMP/tty.typescript" > "$TMP/tty.out"
  grep -q 'CLI_OUTPUT' "$TMP/tty.out"
  grep -q 'exec --interactive --tty api aptt' "$APTT_TEST_DOCKER_LOG"

  # A terminal wrapper may redirect stdout but still provide /dev/tty.
  : > "$APTT_TEST_DOCKER_LOG"
  script -q -e -c "$TMP/aptt > $TMP/redirected.out" "$TMP/tty.redirected.typescript" >/dev/null
  grep -q 'exec --interactive --tty api aptt' "$APTT_TEST_DOCKER_LOG"
fi

: > "$APTT_TEST_DOCKER_LOG"
HELP_OUTPUT="$("$TMP/aptt" tools list --help)"
grep -q 'CLI_OUTPUT' <<< "$HELP_OUTPUT"
! grep -q 'COMPOSE_CONTAINER_SUMMARY' <<< "$HELP_OUTPUT"
! grep -q ' up ' "$APTT_TEST_DOCKER_LOG"
! grep -q -- '--build' "$APTT_TEST_DOCKER_LOG"
grep -q -- '--no-deps' "$APTT_TEST_DOCKER_LOG"
grep -q -- '--progress quiet' "$APTT_TEST_DOCKER_LOG"

# Knowledge Base commands use host Python and never start Docker services.
: > "$APTT_TEST_DOCKER_LOG"
: > "$APTT_TEST_PYTHON_LOG"
KB_OUTPUT=$("$TMP/aptt" kb search nmap)
grep -q "^KB_NATIVE_OUTPUT$" <<< "$KB_OUTPUT"
grep -q "aptt-kb.py kb search nmap" "$APTT_TEST_PYTHON_LOG"
! grep -q "compose" "$APTT_TEST_DOCKER_LOG"

# Routine commands start already-built services quietly, skip migrations,
# then return the CLI's stdout unchanged.
: > "$APTT_TEST_DOCKER_LOG"
NORMAL_OUTPUT="$("$TMP/aptt" tools list 2>&1)"
grep -q '^CLI_OUTPUT$' <<< "$NORMAL_OUTPUT"
! grep -q 'COMPOSE_CONTAINER_SUMMARY' <<< "$NORMAL_OUTPUT"
! grep -q 'COMPOSE_CONTAINER_SUMMARY_STDERR' <<< "$NORMAL_OUTPUT"
grep -q 'compose .* up -d --no-deps postgres api worker' "$APTT_TEST_DOCKER_LOG"
grep -q 'compose --progress quiet .* exec -T api aptt tools list' "$APTT_TEST_DOCKER_LOG"
! grep -q -- '--build' "$APTT_TEST_DOCKER_LOG"
! grep -q 'migrate' "$APTT_TEST_DOCKER_LOG"

printf 'CLI launcher tests passed.\n'
