#!/usr/bin/env bash
# APTT first-time installer and runtime provisioner.
#
# Safe to run as a normal user, as root, via `sudo`, `sudo su`, or `curl | bash`.
#
# Directory selection (first match wins):
#   1. APTT_APP_DIR environment variable
#   2. the checkout this script lives in (bash scripts/install.sh)
#   3. <home of the installing account>/.local/share/aptt/app
# The checkout, .env, launcher and every `aptt` symlink always refer to ONE copy.
set -Eeuo pipefail
 
REPO_URL="https://github.com/pohib/us3fult00l.git"
GLOBAL_BIN="/usr/local/bin/aptt"
 
say()  { printf '[APTT] %s\n' "$*"; }
warn() { printf '[APTT] WARNING: %s\n' "$*" >&2; }
die()  { printf '[APTT] ERROR: %s\n' "$*" >&2; exit 1; }
is_root() { [ "$(id -u)" -eq 0 ]; }
 
run_privileged() {
  if is_root; then "$@"; return; fi
  command -v sudo >/dev/null 2>&1 || die "sudo is required to install system packages and configure Docker."
  sudo "$@"
}
 
home_of() {
  local h=""
  if command -v getent >/dev/null 2>&1; then
    h="$(getent passwd "$1" | cut -d: -f6)"
  fi
  if [ -z "$h" ]; then
    h="$(eval echo "~$1")"
  fi
  printf '%s' "$h"
}
 
file_owner() {
  stat -c '%U' "$1" 2>/dev/null || stat -f '%Su' "$1"
}
 
main() {
  # ---------------------------------------------------------------- locate app
  local src="${BASH_SOURCE[0]:-}" checkout=""
  if [ -n "$src" ] && [ -f "$src" ]; then
    local d
    d="$(cd -P -- "$(dirname -- "$src")/.." >/dev/null 2>&1 && pwd || true)"
    if [ -n "$d" ] && [ -d "$d/.git" ] && [ -f "$d/compose.yaml" ]; then
      checkout="$d"
    fi
  fi
 
  local invoking_user="${SUDO_USER:-$(id -un)}"
  getent passwd "$invoking_user" >/dev/null 2>&1 || [ "$(uname -s)" = "Darwin" ] \
    || die "Cannot resolve installation account: $invoking_user"
 
  local APP
  if [ -n "${APTT_APP_DIR:-}" ]; then
    APP="$APTT_APP_DIR"
  elif [ -n "$checkout" ]; then
    APP="$checkout"
  else
    local inv_home
    inv_home="$(home_of "$invoking_user")"
    [ -n "$inv_home" ] || die "Cannot determine home directory for $invoking_user"
    APP="${XDG_DATA_HOME:-$inv_home/.local/share}/aptt/app"
  fi
 
  local OWNER
  if [ -e "$APP" ]; then OWNER="$(file_owner "$APP")"; else OWNER="$invoking_user"; fi
  local OWNER_HOME
  OWNER_HOME="$(home_of "$OWNER")"
  local ROOT_DIR
  ROOT_DIR="$(dirname "$APP")"
  local ENV_FILE="$APP/.env"
  local LAUNCHER="$APP/bin/aptt"
 
  say "Installation directory: $APP (owner: $OWNER)"
 
  # ------------------------------------------------------------- dependencies
  case "$(uname -s)" in
    Linux)  install_linux_dependencies "$OWNER" ;;
    Darwin) install_macos_dependencies ;;
    *) die "Unsupported operating system." ;;
  esac
 
  docker_cli() {
    if docker info >/dev/null 2>&1; then
      docker "$@"
    elif ! is_root && command -v sudo >/dev/null 2>&1; then
      sudo docker "$@"
    else
      die "Docker daemon is unavailable. Check: systemctl status docker"
    fi
  }
 
  compose() {
    docker_cli compose --env-file "$ENV_FILE" -f "$APP/compose.yaml" --project-directory "$APP" "$@"
  }
 
  # --------------------------------------------------------------- source tree
  mkdir -p "$ROOT_DIR"
  if [ ! -d "$APP/.git" ]; then
    [ ! -e "$APP" ] || die "$APP exists but is not a Git checkout. Move it aside before installing."
    # Fetch only the runtime source tree. The repository keeps its full
    # development history and tests on GitHub; a user installation receives
    # only the files needed to build and run APTT.
    git clone --filter=blob:none --depth 1 --sparse "$REPO_URL" "$APP" \
      || die "Unable to clone the APTT repository."
    if ! git -C "$APP" sparse-checkout set --no-cone \
      '/*' '!/*/' \
      '/assets/' '/knowledge-base/' '/migrations/' '/scripts/' '/src/'; then
      # Do not leave a half-prepared checkout behind: a subsequent installer
      # run would otherwise mistake it for a complete existing installation.
      rm -rf -- "$APP"
      die "Unable to prepare the APTT runtime-only checkout."
    fi
  else
    say "Using existing checkout; install.sh does not pull source updates."
    say "To update APTT, run: bash \"$APP/scripts/update.sh\""
  fi
  say "Checkout is at commit: $(git -c safe.directory="$APP" -C "$APP" rev-parse --short HEAD)"

  # ------------------------------------------------------------------- .env
  mkdir -p "$APP/bin" "$APP/input" "$APP/data"
  if [ ! -f "$ENV_FILE" ]; then
    local pg_pw api_token
    pg_pw="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
    api_token="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
    cat > "$ENV_FILE" <<EOF
COMPOSE_PROJECT_NAME=app
POSTGRES_DB=aptt
POSTGRES_USER=aptt
POSTGRES_PASSWORD=$pg_pw
APTT_API_TOKEN=$api_token
APTT_PORT=8765
APTT_WORKER_CONCURRENCY=1
EOF
    chmod 600 "$ENV_FILE"
    say "Generated a new .env with fresh credentials."
  elif ! grep -q '^COMPOSE_PROJECT_NAME=' "$ENV_FILE"; then
    # Pin the Compose project name so images, containers and the volume are the
    # same no matter which directory/user runs the installer or the launcher.
    printf '\nCOMPOSE_PROJECT_NAME=app\n' >> "$ENV_FILE"
    say "Pinned COMPOSE_PROJECT_NAME=app in .env."
  fi
 
  # --------------------------------------------------------- launcher + links
  install -m 755 "$APP/scripts/aptt-launcher.sh" "$LAUNCHER"
 
  link_launcher() {
    local dir="$1"
    [ -n "$dir" ] || return 0
    mkdir -p "$dir"
    ln -sfn "$LAUNCHER" "$dir/aptt"
  }
  link_launcher "$OWNER_HOME/.local/bin"
  if [ -n "${HOME:-}" ] && [ "$HOME" != "$OWNER_HOME" ]; then
    link_launcher "$HOME/.local/bin"
  fi
  run_privileged ln -sfn "$LAUNCHER" "$GLOBAL_BIN"
 
  warn_other_copies "$APP"
 
  # ------------------------------------------------------------ build images
  say "Building ALL images (including the CLI image)."
  compose build api worker migrate cli
 
  # ---------------------------------------------------------------- database
  say "Starting PostgreSQL."
  compose up -d postgres
  wait_for_postgres compose
 
  sync_db_password compose "$ENV_FILE" "$APP"
 
  say "Applying PostgreSQL migrations."
  compose run --no-deps --rm migrate
 
  say "Starting API and Worker."
  compose up -d --no-deps api worker
 
  say "Waiting for the API health check."
  local attempt
  for attempt in $(seq 1 90); do
    if compose exec -T api python -c 'import os, urllib.request; request = urllib.request.Request("http://127.0.0.1:8765/health", headers={"Authorization": "Bearer " + os.environ["APTT_API_TOKEN"]}); urllib.request.urlopen(request, timeout=3)' >/dev/null 2>&1; then
      break
    fi
    if [ "$attempt" -eq 90 ]; then
      compose ps
      compose logs --tail=100 postgres migrate api worker
      die "APTT API did not become healthy. See the service logs above."
    fi
    sleep 2
  done
 
  say "Checking the CLI entry point."
  compose run --no-deps --rm cli --help >/dev/null || die "CLI smoke test failed."
 
  # --------------------------------------------------------------- ownership
  if [ "$OWNER" != "root" ]; then
    run_privileged chown -R "$OWNER":"$(id -gn "$OWNER")" "$ROOT_DIR"
  fi
 
  say "Installation completed."
  say "Application data: $APP"
  say "PostgreSQL data is stored in the Docker volume aptt-postgres-data."
  say "Run: hash -r && aptt        (interactive workspace; 'aptt --help' for commands)"
}
 
# --------------------------------------------------------------------- helpers
install_linux_dependencies() {
  local owner="$1"
  [ -r /etc/os-release ] || die "Cannot identify this Linux distribution."
  . /etc/os-release
  command -v apt-get >/dev/null 2>&1 || die "Automatic installation currently supports APT-based distributions."
 
  local packages=()
  local docker_package_status=""

  dpkg-query -s ca-certificates 2>/dev/null | grep -q 'Status: install ok installed' || packages+=(ca-certificates)
  command -v curl >/dev/null 2>&1 || packages+=(curl)
  command -v git >/dev/null 2>&1 || packages+=(git)

  # Kali splits the Docker daemon (docker.io) and client binary (docker-cli)
  # into separate packages. Debian/Ubuntu's docker.io package normally ships
  # both, so keep their package selection distro-specific.
  if ! command -v docker >/dev/null 2>&1; then
    case "${ID:-}" in
      kali) packages+=(docker-cli) ;;
      *)    packages+=(docker.io) ;;
    esac
  fi

  if dpkg-query -W -f='${Status}' docker.io 2>/dev/null | grep -q 'install ok installed'; then
    docker_package_status="installed"
  fi
  if [ -z "$docker_package_status" ] && ! command -v dockerd >/dev/null 2>&1; then
    packages+=(docker.io)
  fi

  if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
    case "${ID:-}" in
      kali|debian) packages+=(docker-compose) ;;
      ubuntu) packages+=(docker-compose-v2) ;;
      *) packages+=(docker-compose) ;;
    esac
  fi

  if (("${#packages[@]}")); then
    # De-duplicate package names while preserving their order.
    local unique_packages=() package
    for package in "${packages[@]}"; do
      case " ${unique_packages[*]} " in
        *" $package "*) ;;
        *) unique_packages+=("$package") ;;
      esac
    done
    say "Installing missing packages: ${unique_packages[*]}"
    run_privileged apt-get update
    run_privileged apt-get install -y --no-install-recommends "${unique_packages[@]}"
  fi

  command -v git >/dev/null 2>&1 || die "Git installation failed."
  if ! command -v docker >/dev/null 2>&1; then
    if [ "${ID:-}" = "kali" ]; then
      die "Docker CLI is still unavailable after installing docker-cli. Check: dpkg -L docker-cli"
    fi
    die "Docker CLI is unavailable after installing Docker Engine. Check: dpkg -L docker.io"
  fi
  docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is unavailable after package installation. Install the Docker Compose v2 CLI plugin and rerun the installer."

  if ! getent group docker >/dev/null 2>&1; then
    run_privileged groupadd --system docker
  fi
  if [ "$owner" != "root" ] && ! id -nG "$owner" | tr ' ' '\n' | grep -qx docker; then
    say "Adding $owner to the docker group for future logins."
    run_privileged usermod -aG docker "$owner"
  fi
 
  if command -v systemctl >/dev/null 2>&1; then
    run_privileged systemctl enable --now docker
  elif command -v service >/dev/null 2>&1; then
    run_privileged service docker start
  else
    die "Docker is installed, but this system has no supported service manager."
  fi
}
 
install_macos_dependencies() {
  command -v brew >/dev/null 2>&1 || die "Homebrew is required to install Docker Desktop and Git automatically. Install Homebrew, then rerun."
  command -v git >/dev/null 2>&1 || brew install git
  command -v curl >/dev/null 2>&1 || brew install curl
  if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
    brew install --cask docker
  fi
  open -a Docker >/dev/null 2>&1 || true
  local attempt
  for attempt in $(seq 1 90); do
    docker info >/dev/null 2>&1 && break
    [ "$attempt" -lt 90 ] || die "Docker Desktop did not start. Open Docker Desktop, complete its first-run setup, and rerun the installer."
    sleep 2
  done
  docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is unavailable in Docker Desktop."
}
 
wait_for_postgres() {
  local compose_fn="$1" attempt
  for attempt in $(seq 1 60); do
    if "$compose_fn" exec -T postgres sh -c 'pg_isready -U "$POSTGRES_USER" -d "$POSTGRES_DB"' >/dev/null 2>&1; then
      return 0
    fi
    sleep 2
  done
  "$compose_fn" logs --tail=50 postgres || true
  die "PostgreSQL did not become ready."
}
 
env_get() {
  # env_get FILE KEY -> value (no quotes handling; generated values are hex)
  grep -E "^$2=" "$1" | tail -n1 | cut -d= -f2-
}
 
# Make sure the password stored in the persistent volume matches .env.
# Data is never removed; a backup is taken before the role password is changed.
sync_db_password() {
  local compose_fn="$1" env_file="$2" app="$3"
  local user db pw
  user="$(env_get "$env_file" POSTGRES_USER)"; user="${user:-aptt}"
  db="$(env_get "$env_file" POSTGRES_DB)";     db="${db:-aptt}"
  pw="$(env_get "$env_file" POSTGRES_PASSWORD)"
  [ -n "$pw" ] || die "POSTGRES_PASSWORD is empty in $env_file."
 
  # Connect via the container's own IP: the local socket and 127.0.0.1 are
  # 'trust' in the official image, so only a non-loopback address really tests
  # password authentication.
  local check_cmd='ip=$(hostname -i | cut -d" " -f1); [ -n "$ip" ] || exit 2; psql -h "$ip" -U "$PGU" -d "$PGD" -tAc "select 1"'
  if "$compose_fn" exec -T -e PGPASSWORD="$pw" -e PGU="$user" -e PGD="$db" postgres sh -c "$check_cmd" >/dev/null 2>&1; then
    say "Database password matches .env."
    return 0
  fi
 
  warn "Database password differs from .env (retained volume). Backing up and aligning the role password."
  local backups="$app/backups" dump
  mkdir -p "$backups"
  chmod 700 "$backups"
  dump="$backups/aptt-pre-password-sync-$(date -u +%Y%m%dT%H%M%SZ).dump"
  "$compose_fn" exec -T postgres sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' > "$dump" \
    || die "Backup failed; refusing to change the database password."
  [ -s "$dump" ] || die "Backup is empty; refusing to change the database password."
  say "Backup written: $dump"
 
  "$compose_fn" exec -T -e NEWPW="$pw" postgres sh -c \
    'psql -v ON_ERROR_STOP=1 -v pw="$NEWPW" -U "$POSTGRES_USER" -d "$POSTGRES_DB"' \
    <<< "ALTER ROLE CURRENT_USER WITH PASSWORD :'pw';" >/dev/null \
    || die "Could not align the database password. Diagnose PostgreSQL before touching volumes."
 
  if "$compose_fn" exec -T -e PGPASSWORD="$pw" -e PGU="$user" -e PGD="$db" postgres sh -c "$check_cmd" >/dev/null 2>&1; then
    say "Database password now matches .env."
  else
    die "Password still rejected after ALTER ROLE."
  fi
}
 
warn_other_copies() {
  local app="$1" other
  for other in /root/.local/share/aptt/app /home/*/.local/share/aptt/app; do
    [ -d "$other/.git" ] || continue
    [ "$(cd -P "$other" && pwd)" = "$(cd -P "$app" && pwd)" ] && continue
    warn "Another APTT copy exists: $other"
    warn "All 'aptt' commands now point to $app. Do not run the other copy: it shares Docker images and the database volume but may have a different .env. Remove it when you no longer need it."
  done
}
 
main "$@"
exit $?