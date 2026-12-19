#!/usr/bin/env bash
set -Eeuo pipefail
trap 'status=$?; printf "Installer contract failed at line %s: %s (exit %s)\\n" "$LINENO" "$BASH_COMMAND" "$status" >&2; exit "$status"' ERR

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
LINUX_INSTALLER="$ROOT/scripts/install.sh"
WINDOWS_INSTALLER="$ROOT/scripts/install.ps1"

bash -n "$LINUX_INSTALLER"
grep -Fq 'git clone --filter=blob:none --depth 1 --sparse' "$LINUX_INSTALLER"
grep -Fq 'git -C "$APP" sparse-checkout set --no-cone' "$LINUX_INSTALLER"
grep -Fq "'/*' '!/*/'" "$LINUX_INSTALLER"
grep -Fq "'/assets/' '/knowledge-base/' '/migrations/' '/scripts/' '/src/'" "$LINUX_INSTALLER"
! grep -Fq "'/tests/'" <(sed -n '/sparse-checkout set --no-cone/,/|| die/p' "$LINUX_INSTALLER")
test "$(head -n 1 "$LINUX_INSTALLER")" = "#!/usr/bin/env bash"
! grep -Fxq "Install" "$LINUX_INSTALLER"
bash -n "$ROOT/scripts/update.sh"
bash -n "$ROOT/scripts/aptt-launcher.sh"

grep -Fq '"Authorization": "Bearer " + os.environ["APTT_API_TOKEN"]' "$LINUX_INSTALLER"
grep -Fq 'compose run --no-deps --rm cli --help' "$LINUX_INSTALLER"
! grep -Fq 'compose run --build' "$LINUX_INSTALLER"
! grep -Fq 'pull --ff-only' "$LINUX_INSTALLER"
grep -Fq 'install.sh does not pull source updates' "$LINUX_INSTALLER"
grep -Fq 'pull --ff-only' "$ROOT/scripts/update.sh"
grep -Fq 'APTT_APP_DIR="$app" bash "$app/scripts/install.sh"' "$ROOT/scripts/update.sh"
grep -Fq 'if [ -n "${APTT_APP_DIR:-}" ]; then' "$ROOT/scripts/update.sh"
! grep -Fq '\\${APTT_APP_DIR' "$ROOT/scripts/update.sh"
grep -Fq 'compose exec --interactive --tty api aptt' "$ROOT/scripts/aptt-launcher.sh"

# The CLI service must not append --help to every bare invocation. With
# entrypoint=aptt and an empty command, `compose run cli` reaches the
# Python entry point with no arguments; explicit help remains `cli --help`.
CLI_SERVICE="$(sed -n '/^  cli:/,/^volumes:/p' "$ROOT/compose.yaml")"
grep -Fq 'entrypoint: ["aptt"]' <<< "$CLI_SERVICE"
grep -Fq 'command: []' <<< "$CLI_SERVICE"
grep -Fq 'aptt-cli-config:/home/aptt/.config' <<< "$CLI_SERVICE"
WORKER_SERVICE="$(sed -n '/^  worker:/,/^  cli:/p' "$ROOT/compose.yaml")"
grep -Fq 'aptt-cli-config:/home/aptt/.config' <<< "$WORKER_SERVICE"
grep -Fq 'aptt-cli-config:' "$ROOT/compose.yaml"
grep -Fq -- '--create-home --home-dir /home/aptt aptt' "$ROOT/Dockerfile"
grep -Fq 'HOME=/home/aptt' "$ROOT/Dockerfile"
grep -Fq 'XDG_CONFIG_HOME=/home/aptt/.config' "$ROOT/Dockerfile"
grep -Fq 'ARG APTT_INSTALL_HTTPX=0' "$ROOT/Dockerfile"
grep -Fq 'httpx_1.13.1_linux_amd64.zip' "$ROOT/Dockerfile"
grep -Fq 'httpx_1.13.1_linux_arm64.zip' "$ROOT/Dockerfile"
grep -Fq 'unzip -p /tmp/httpx.zip httpx > /usr/local/bin/pd-httpx' "$ROOT/Dockerfile"
grep -Fq 'pd-httpx -version' "$ROOT/Dockerfile"
! grep -Fq 'unzip -p /tmp/httpx.zip httpx > /usr/local/bin/httpx' "$ROOT/Dockerfile"
grep -Fq 'APTT_INSTALL_HTTPX: "1"' "$ROOT/compose.yaml"
! grep -Fq 'command: ["--help"]' <<< "$CLI_SERVICE"
grep -Fq 'compose run --no-deps --rm cli --help' "$LINUX_INSTALLER"


# Exercise update.sh with and without APTT_APP_DIR under `set -u`.
UPDATE_TEST_ROOT="$(mktemp -d)"
trap 'rm -rf "$UPDATE_TEST_ROOT"' EXIT
mkdir -p "$UPDATE_TEST_ROOT/bin" "$UPDATE_TEST_ROOT/explicit/.git" "$UPDATE_TEST_ROOT/explicit/scripts"
cat > "$UPDATE_TEST_ROOT/bin/git" <<'GIT'
#!/usr/bin/env bash
case "$*" in
  *"rev-parse --short HEAD"*) printf 'testsha\\n' ;;
  *"pull --ff-only"*) exit 0 ;;
  *) exit 2 ;;
esac
GIT
chmod +x "$UPDATE_TEST_ROOT/bin/git"
cat > "$UPDATE_TEST_ROOT/explicit/scripts/install.sh" <<'INSTALL'
#!/usr/bin/env bash
printf '%s' "${APTT_APP_DIR:?}" > "$APTT_TEST_INSTALL_MARKER"
INSTALL
touch "$UPDATE_TEST_ROOT/explicit/compose.yaml"
APTT_APP_DIR="$UPDATE_TEST_ROOT/explicit" APTT_TEST_INSTALL_MARKER="$UPDATE_TEST_ROOT/explicit.marker" PATH="$UPDATE_TEST_ROOT/bin:$PATH" bash "$ROOT/scripts/update.sh" >/dev/null
grep -Fxq "$UPDATE_TEST_ROOT/explicit" "$UPDATE_TEST_ROOT/explicit.marker"

mkdir -p "$UPDATE_TEST_ROOT/discovered/.git" "$UPDATE_TEST_ROOT/discovered/scripts"
cp "$ROOT/scripts/update.sh" "$UPDATE_TEST_ROOT/discovered/scripts/update.sh"
cp "$UPDATE_TEST_ROOT/explicit/scripts/install.sh" "$UPDATE_TEST_ROOT/discovered/scripts/install.sh"
touch "$UPDATE_TEST_ROOT/discovered/compose.yaml"
env -u APTT_APP_DIR APTT_TEST_INSTALL_MARKER="$UPDATE_TEST_ROOT/discovered.marker" PATH="$UPDATE_TEST_ROOT/bin:$PATH" bash "$UPDATE_TEST_ROOT/discovered/scripts/update.sh" >/dev/null
grep -Fxq "$UPDATE_TEST_ROOT/discovered" "$UPDATE_TEST_ROOT/discovered.marker"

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


# New commits on the same branch/ref must supersede older CI runs.
CI_WORKFLOW="$ROOT/.github/workflows/ci.yml"
grep -Fq 'group: ${{ github.workflow }}-${{ github.ref }}' "$CI_WORKFLOW"
grep -Fq 'cancel-in-progress: true' "$CI_WORKFLOW"
