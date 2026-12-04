#!/usr/bin/env bash
set -Eeuo pipefail

REPO_URL="https://github.com/pohib/us3fult00l.git"
say() { printf '[APTT] %s\n' "$*"; }
die() { printf '[APTT] ERROR: %s\n' "$*" >&2; exit 1; }
is_root() { [ "$(id -u)" -eq 0 ]; }

run_privileged() {
  if is_root; then "$@"; return; fi
  command -v sudo >/dev/null 2>&1 || die "sudo is required to install system packages and configure Docker."
  sudo "$@"
}

package_installed() {
  dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q '^install ok installedTARGET_USER="${SUDO_USER:-$(id -un)}"
getent passwd "$TARGET_USER" >/dev/null 2>&1 || die "Cannot resolve installation account: $TARGET_USER"
TARGET_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6)"
[ -n "$TARGET_HOME" ] || die "Cannot determine home directory for $TARGET_USER"
ROOT="${XDG_DATA_HOME:-$TARGET_HOME/.local/share}/aptt"
APP="$ROOT/app"
ENV_FILE="$APP/.env"
LAUNCHER="$APP/bin/aptt"
GLOBAL_BIN="/usr/local/bin/aptt"

install_linux_dependencies() {
  [ -r /etc/os-release ] || die "Cannot identify this Linux distribution."
  . /etc/os-release
  command -v apt-get >/dev/null 2>&1 || die "Automatic installation currently supports APT-based distributions."

  local packages=()
  package_installed ca-certificates || packages+=(ca-certificates)
  package_installed curl || packages+=(curl)
  package_installed git || packages+=(git)
  command -v docker >/dev/null 2>&1 || packages+=(docker.io)

  if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
    case "${ID:-}" in
      kali|debian) packages+=(docker-compose) ;;
      ubuntu) packages+=(docker-compose-v2) ;;
      *) packages+=(docker-compose) ;;
    esac
  fi

  if (("${#packages[@]}")); then
    say "Installing missing packages: ${packages[*]}"
    say "Refreshing APT package indexes."
    run_privileged apt-get update
    run_privileged apt-get install -y --no-install-recommends "${packages[@]}"
  else
    say "System dependencies are already installed; skipping apt-get update."
  fi

  command -v git >/dev/null 2>&1 || die "Git installation failed."
  command -v docker >/dev/null 2>&1 || die "Docker Engine installation failed."
  docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is unavailable after package installation."

  if ! getent group docker >/dev/null 2>&1; then
    run_privileged groupadd --system docker
  fi
  if [ "$TARGET_USER" != "root" ] && ! id -nG "$TARGET_USER" | tr ' ' '\n' | grep -qx docker; then
    say "Adding $TARGET_USER to the docker group for future logins."
    run_privileged usermod -aG docker "$TARGET_USER"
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
  if ! command -v docker >/dev/null 2>&1; then
    brew install --cask docker
  fi
  if ! docker compose version >/dev/null 2>&1; then
    brew install --cask docker
  fi
  open -a Docker >/dev/null 2>&1 || true
  for attempt in $(seq 1 90); do
    docker info >/dev/null 2>&1 && break
    [ "$attempt" -lt 90 ] || die "Docker Desktop did not start. Open Docker Desktop, complete its first-run setup, and rerun the installer."
    sleep 2
  done
  docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is unavailable in Docker Desktop."
}

case "$(uname -s)" in
  Linux) install_linux_dependencies ;;
  Darwin) install_macos_dependencies ;;
  *) die "Unsupported operating system." ;;
esac

docker_cli() {
  if docker info >/dev/null 2>&1; then
    docker "$@"
  elif [ "$TARGET_USER" != "root" ] && command -v sudo >/dev/null 2>&1; then
    sudo docker "$@"
  else
    die "Docker daemon is unavailable. Check: systemctl status docker"
  fi
}

compose() {
  docker_cli compose --env-file "$ENV_FILE" -f "$APP/compose.yaml" --project-directory "$APP" "$@"
}

say "Preparing application directory: $APP"
mkdir -p "$ROOT"
if [ ! -d "$APP/.git" ]; then
  [ ! -e "$APP" ] || die "$APP exists but is not a Git checkout. Move it aside before installing."
  git clone "$REPO_URL" "$APP" || die "Unable to clone the APTT repository."
else
  git -C "$APP" pull --ff-only || die "Unable to update the existing checkout (local changes or divergent history)."
fi

mkdir -p "$APP/bin" "$APP/input" "$APP/data"
if [ ! -f "$ENV_FILE" ]; then
  POSTGRES_PASSWORD="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
  APTT_API_TOKEN="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
  cat > "$ENV_FILE" <<EOF
POSTGRES_DB=aptt
POSTGRES_USER=aptt
POSTGRES_PASSWORD=$POSTGRES_PASSWORD
APTT_API_TOKEN=$APTT_API_TOKEN
APTT_PORT=8765
APTT_WORKER_CONCURRENCY=1
EOF
  chmod 600 "$ENV_FILE"
fi

cat > "$LAUNCHER" <<'LAUNCHER_EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
SELF="$(readlink -f -- "${BASH_SOURCE[0]}")"
APP="$(cd -- "$(dirname -- "$SELF")/.." && pwd)"
ENV_FILE="$APP/.env"

docker_cli() {
  if docker info >/dev/null 2>&1; then
    docker "$@"
  else
    sudo docker "$@"
  fi
}
compose() {
  docker_cli compose --env-file "$ENV_FILE" -f "$APP/compose.yaml" --project-directory "$APP" "$@"
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  compose --progress quiet run --no-deps --rm cli "$@"
  exit $?
fi

compose --progress quiet up -d --no-deps postgres api worker >/dev/null 2>&1
compose --progress quiet run --no-deps --rm cli "$@"
LAUNCHER_EOF
chmod 755 "$LAUNCHER"

if [ "$TARGET_USER" != "root" ]; then
  run_privileged chown -R "$TARGET_USER":"$(id -gn "$TARGET_USER")" "$ROOT"
fi
mkdir -p "$TARGET_HOME/.local/bin"
ln -sfn "$LAUNCHER" "$TARGET_HOME/.local/bin/aptt"
run_privileged ln -sfn "$LAUNCHER" "$GLOBAL_BIN"

say "Building images, applying PostgreSQL migrations, and starting APTT services."
compose up --build -d postgres api worker

APTT_PORT="$(sed -n 's/^APTT_PORT=//p' "$ENV_FILE" | tail -n 1)"
APTT_PORT="${APTT_PORT:-8765}"
[[ "$APTT_PORT" =~ ^[0-9]+$ ]] && [ "$APTT_PORT" -ge 1 ] && [ "$APTT_PORT" -le 65535 ] || die "APTT_PORT in $ENV_FILE must be a valid TCP port."

say "Waiting for the API health check on port $APTT_PORT."
for attempt in $(seq 1 90); do
  if curl --silent --show-error --fail "http://127.0.0.1:$APTT_PORT/health" >/dev/null 2>&1; then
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
compose run --build --no-deps --rm cli --help >/dev/null || die "CLI smoke test failed."

say "Installation completed."
say "Run these commands in this terminal: aptt --help"
say "Then try: aptt tools list"
if [ "$TARGET_USER" != "root" ]; then
  say "$TARGET_USER was added to the docker group. The installer uses sudo for Docker until the next login; after logging in again, Docker can be used without sudo."
fi
say "Application data: $APP"
say "PostgreSQL data is stored in the Docker volume aptt-postgres-data."

}

TARGET_USER="${SUDO_USER:-$(id -un)}"
getent passwd "$TARGET_USER" >/dev/null 2>&1 || die "Cannot resolve installation account: $TARGET_USER"
TARGET_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6)"
[ -n "$TARGET_HOME" ] || die "Cannot determine home directory for $TARGET_USER"
ROOT="${XDG_DATA_HOME:-$TARGET_HOME/.local/share}/aptt"
APP="$ROOT/app"
ENV_FILE="$APP/.env"
LAUNCHER="$APP/bin/aptt"
GLOBAL_BIN="/usr/local/bin/aptt"

install_linux_dependencies() {
  [ -r /etc/os-release ] || die "Cannot identify this Linux distribution."
  . /etc/os-release
  command -v apt-get >/dev/null 2>&1 || die "Automatic installation currently supports APT-based distributions."

  local packages=()
  command -v ca-certificates >/dev/null 2>&1 || packages+=(ca-certificates)
  command -v curl >/dev/null 2>&1 || packages+=(curl)
  command -v git >/dev/null 2>&1 || packages+=(git)
  command -v docker >/dev/null 2>&1 || packages+=(docker.io)

  if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
    case "${ID:-}" in
      kali|debian) packages+=(docker-compose) ;;
      ubuntu) packages+=(docker-compose-v2) ;;
      *) packages+=(docker-compose) ;;
    esac
  fi

  if (("${#packages[@]}")); then
    say "Installing missing packages: ${packages[*]}"
    run_privileged apt-get update
    run_privileged apt-get install -y --no-install-recommends "${packages[@]}"
  fi

  command -v git >/dev/null 2>&1 || die "Git installation failed."
  command -v docker >/dev/null 2>&1 || die "Docker Engine installation failed."
  docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is unavailable after package installation."

  if ! getent group docker >/dev/null 2>&1; then
    run_privileged groupadd --system docker
  fi
  if [ "$TARGET_USER" != "root" ] && ! id -nG "$TARGET_USER" | tr ' ' '\n' | grep -qx docker; then
    say "Adding $TARGET_USER to the docker group for future logins."
    run_privileged usermod -aG docker "$TARGET_USER"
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
  if ! command -v docker >/dev/null 2>&1; then
    brew install --cask docker
  fi
  if ! docker compose version >/dev/null 2>&1; then
    brew install --cask docker
  fi
  open -a Docker >/dev/null 2>&1 || true
  for attempt in $(seq 1 90); do
    docker info >/dev/null 2>&1 && break
    [ "$attempt" -lt 90 ] || die "Docker Desktop did not start. Open Docker Desktop, complete its first-run setup, and rerun the installer."
    sleep 2
  done
  docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is unavailable in Docker Desktop."
}

case "$(uname -s)" in
  Linux) install_linux_dependencies ;;
  Darwin) install_macos_dependencies ;;
  *) die "Unsupported operating system." ;;
esac

docker_cli() {
  if docker info >/dev/null 2>&1; then
    docker "$@"
  elif [ "$TARGET_USER" != "root" ] && command -v sudo >/dev/null 2>&1; then
    sudo docker "$@"
  else
    die "Docker daemon is unavailable. Check: systemctl status docker"
  fi
}

compose() {
  docker_cli compose --env-file "$ENV_FILE" -f "$APP/compose.yaml" --project-directory "$APP" "$@"
}

say "Preparing application directory: $APP"
mkdir -p "$ROOT"
if [ ! -d "$APP/.git" ]; then
  [ ! -e "$APP" ] || die "$APP exists but is not a Git checkout. Move it aside before installing."
  git clone "$REPO_URL" "$APP" || die "Unable to clone the APTT repository."
else
  git -C "$APP" pull --ff-only || die "Unable to update the existing checkout (local changes or divergent history)."
fi

mkdir -p "$APP/bin" "$APP/input" "$APP/data"
if [ ! -f "$ENV_FILE" ]; then
  POSTGRES_PASSWORD="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
  APTT_API_TOKEN="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
  cat > "$ENV_FILE" <<EOF
POSTGRES_DB=aptt
POSTGRES_USER=aptt
POSTGRES_PASSWORD=$POSTGRES_PASSWORD
APTT_API_TOKEN=$APTT_API_TOKEN
APTT_PORT=8765
APTT_WORKER_CONCURRENCY=1
EOF
  chmod 600 "$ENV_FILE"
fi

cat > "$LAUNCHER" <<'LAUNCHER_EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
SELF="$(readlink -f -- "${BASH_SOURCE[0]}")"
APP="$(cd -- "$(dirname -- "$SELF")/.." && pwd)"
ENV_FILE="$APP/.env"

docker_cli() {
  if docker info >/dev/null 2>&1; then
    docker "$@"
  else
    sudo docker "$@"
  fi
}
compose() {
  docker_cli compose --env-file "$ENV_FILE" -f "$APP/compose.yaml" --project-directory "$APP" "$@"
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  compose run --build --no-deps --rm cli "$@"
  exit $?
fi

compose up --build -d postgres api worker
compose run --rm --no-deps cli "$@"
LAUNCHER_EOF
chmod 755 "$LAUNCHER"

if [ "$TARGET_USER" != "root" ]; then
  run_privileged chown -R "$TARGET_USER":"$(id -gn "$TARGET_USER")" "$ROOT"
fi
mkdir -p "$TARGET_HOME/.local/bin"
ln -sfn "$LAUNCHER" "$TARGET_HOME/.local/bin/aptt"
run_privileged ln -sfn "$LAUNCHER" "$GLOBAL_BIN"

say "Building images, applying PostgreSQL migrations, and starting APTT services."
compose up --build -d postgres api worker

say "Waiting for the API health check."
for attempt in $(seq 1 90); do
  if curl --silent --show-error --fail http://127.0.0.1:8765/health >/dev/null 2>&1; then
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
compose run --build --no-deps --rm cli --help >/dev/null || die "CLI smoke test failed."

say "Installation completed."
say "Run these commands in this terminal: aptt --help"
say "Then try: aptt tools list"
if [ "$TARGET_USER" != "root" ]; then
  say "$TARGET_USER was added to the docker group. The installer uses sudo for Docker until the next login; after logging in again, Docker can be used without sudo."
fi
say "Application data: $APP"
say "PostgreSQL data is stored in the Docker volume aptt-postgres-data."

}
TARGET_USER="${SUDO_USER:-$(id -un)}"
getent passwd "$TARGET_USER" >/dev/null 2>&1 || die "Cannot resolve installation account: $TARGET_USER"
TARGET_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6)"
[ -n "$TARGET_HOME" ] || die "Cannot determine home directory for $TARGET_USER"
ROOT="${XDG_DATA_HOME:-$TARGET_HOME/.local/share}/aptt"
APP="$ROOT/app"
ENV_FILE="$APP/.env"
LAUNCHER="$APP/bin/aptt"
GLOBAL_BIN="/usr/local/bin/aptt"

install_linux_dependencies() {
  [ -r /etc/os-release ] || die "Cannot identify this Linux distribution."
  . /etc/os-release
  command -v apt-get >/dev/null 2>&1 || die "Automatic installation currently supports APT-based distributions."

  local packages=()
  package_installed ca-certificates || packages+=(ca-certificates)
  package_installed curl || packages+=(curl)
  package_installed git || packages+=(git)
  command -v docker >/dev/null 2>&1 || packages+=(docker.io)

  if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
    case "${ID:-}" in
      kali|debian) packages+=(docker-compose) ;;
      ubuntu) packages+=(docker-compose-v2) ;;
      *) packages+=(docker-compose) ;;
    esac
  fi

  if (("${#packages[@]}")); then
    say "Installing missing packages: ${packages[*]}"
    say "Refreshing APT package indexes."
    run_privileged apt-get update
    run_privileged apt-get install -y --no-install-recommends "${packages[@]}"
  else
    say "System dependencies are already installed; skipping apt-get update."
  fi

  command -v git >/dev/null 2>&1 || die "Git installation failed."
  command -v docker >/dev/null 2>&1 || die "Docker Engine installation failed."
  docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is unavailable after package installation."

  if ! getent group docker >/dev/null 2>&1; then
    run_privileged groupadd --system docker
  fi
  if [ "$TARGET_USER" != "root" ] && ! id -nG "$TARGET_USER" | tr ' ' '\n' | grep -qx docker; then
    say "Adding $TARGET_USER to the docker group for future logins."
    run_privileged usermod -aG docker "$TARGET_USER"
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
  if ! command -v docker >/dev/null 2>&1; then
    brew install --cask docker
  fi
  if ! docker compose version >/dev/null 2>&1; then
    brew install --cask docker
  fi
  open -a Docker >/dev/null 2>&1 || true
  for attempt in $(seq 1 90); do
    docker info >/dev/null 2>&1 && break
    [ "$attempt" -lt 90 ] || die "Docker Desktop did not start. Open Docker Desktop, complete its first-run setup, and rerun the installer."
    sleep 2
  done
  docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is unavailable in Docker Desktop."
}

case "$(uname -s)" in
  Linux) install_linux_dependencies ;;
  Darwin) install_macos_dependencies ;;
  *) die "Unsupported operating system." ;;
esac

docker_cli() {
  if docker info >/dev/null 2>&1; then
    docker "$@"
  elif [ "$TARGET_USER" != "root" ] && command -v sudo >/dev/null 2>&1; then
    sudo docker "$@"
  else
    die "Docker daemon is unavailable. Check: systemctl status docker"
  fi
}

compose() {
  docker_cli compose --env-file "$ENV_FILE" -f "$APP/compose.yaml" --project-directory "$APP" "$@"
}

say "Preparing application directory: $APP"
mkdir -p "$ROOT"
if [ ! -d "$APP/.git" ]; then
  [ ! -e "$APP" ] || die "$APP exists but is not a Git checkout. Move it aside before installing."
  git clone "$REPO_URL" "$APP" || die "Unable to clone the APTT repository."
else
  git -C "$APP" pull --ff-only || die "Unable to update the existing checkout (local changes or divergent history)."
fi

mkdir -p "$APP/bin" "$APP/input" "$APP/data"
if [ ! -f "$ENV_FILE" ]; then
  POSTGRES_PASSWORD="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
  APTT_API_TOKEN="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
  cat > "$ENV_FILE" <<EOF
POSTGRES_DB=aptt
POSTGRES_USER=aptt
POSTGRES_PASSWORD=$POSTGRES_PASSWORD
APTT_API_TOKEN=$APTT_API_TOKEN
APTT_PORT=8765
APTT_WORKER_CONCURRENCY=1
EOF
  chmod 600 "$ENV_FILE"
fi

cat > "$LAUNCHER" <<'LAUNCHER_EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
SELF="$(readlink -f -- "${BASH_SOURCE[0]}")"
APP="$(cd -- "$(dirname -- "$SELF")/.." && pwd)"
ENV_FILE="$APP/.env"

docker_cli() {
  if docker info >/dev/null 2>&1; then
    docker "$@"
  else
    sudo docker "$@"
  fi
}
compose() {
  docker_cli compose --env-file "$ENV_FILE" -f "$APP/compose.yaml" --project-directory "$APP" "$@"
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  compose --progress quiet run --no-deps --rm cli "$@"
  exit $?
fi

compose --progress quiet up -d --no-deps postgres api worker >/dev/null 2>&1
compose --progress quiet run --no-deps --rm cli "$@"
LAUNCHER_EOF
chmod 755 "$LAUNCHER"

if [ "$TARGET_USER" != "root" ]; then
  run_privileged chown -R "$TARGET_USER":"$(id -gn "$TARGET_USER")" "$ROOT"
fi
mkdir -p "$TARGET_HOME/.local/bin"
ln -sfn "$LAUNCHER" "$TARGET_HOME/.local/bin/aptt"
run_privileged ln -sfn "$LAUNCHER" "$GLOBAL_BIN"

say "Building images, applying PostgreSQL migrations, and starting APTT services."
compose up --build -d postgres api worker

APTT_PORT="$(sed -n 's/^APTT_PORT=//p' "$ENV_FILE" | tail -n 1)"
APTT_PORT="${APTT_PORT:-8765}"
[[ "$APTT_PORT" =~ ^[0-9]+$ ]] && [ "$APTT_PORT" -ge 1 ] && [ "$APTT_PORT" -le 65535 ] || die "APTT_PORT in $ENV_FILE must be a valid TCP port."

say "Waiting for the API health check on port $APTT_PORT."
for attempt in $(seq 1 90); do
  if curl --silent --show-error --fail "http://127.0.0.1:$APTT_PORT/health" >/dev/null 2>&1; then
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
compose run --build --no-deps --rm cli --help >/dev/null || die "CLI smoke test failed."

say "Installation completed."
say "Run these commands in this terminal: aptt --help"
say "Then try: aptt tools list"
if [ "$TARGET_USER" != "root" ]; then
  say "$TARGET_USER was added to the docker group. The installer uses sudo for Docker until the next login; after logging in again, Docker can be used without sudo."
fi
say "Application data: $APP"
say "PostgreSQL data is stored in the Docker volume aptt-postgres-data."

}

TARGET_USER="${SUDO_USER:-$(id -un)}"
getent passwd "$TARGET_USER" >/dev/null 2>&1 || die "Cannot resolve installation account: $TARGET_USER"
TARGET_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6)"
[ -n "$TARGET_HOME" ] || die "Cannot determine home directory for $TARGET_USER"
ROOT="${XDG_DATA_HOME:-$TARGET_HOME/.local/share}/aptt"
APP="$ROOT/app"
ENV_FILE="$APP/.env"
LAUNCHER="$APP/bin/aptt"
GLOBAL_BIN="/usr/local/bin/aptt"

install_linux_dependencies() {
  [ -r /etc/os-release ] || die "Cannot identify this Linux distribution."
  . /etc/os-release
  command -v apt-get >/dev/null 2>&1 || die "Automatic installation currently supports APT-based distributions."

  local packages=()
  command -v ca-certificates >/dev/null 2>&1 || packages+=(ca-certificates)
  command -v curl >/dev/null 2>&1 || packages+=(curl)
  command -v git >/dev/null 2>&1 || packages+=(git)
  command -v docker >/dev/null 2>&1 || packages+=(docker.io)

  if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
    case "${ID:-}" in
      kali|debian) packages+=(docker-compose) ;;
      ubuntu) packages+=(docker-compose-v2) ;;
      *) packages+=(docker-compose) ;;
    esac
  fi

  if (("${#packages[@]}")); then
    say "Installing missing packages: ${packages[*]}"
    run_privileged apt-get update
    run_privileged apt-get install -y --no-install-recommends "${packages[@]}"
  fi

  command -v git >/dev/null 2>&1 || die "Git installation failed."
  command -v docker >/dev/null 2>&1 || die "Docker Engine installation failed."
  docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is unavailable after package installation."

  if ! getent group docker >/dev/null 2>&1; then
    run_privileged groupadd --system docker
  fi
  if [ "$TARGET_USER" != "root" ] && ! id -nG "$TARGET_USER" | tr ' ' '\n' | grep -qx docker; then
    say "Adding $TARGET_USER to the docker group for future logins."
    run_privileged usermod -aG docker "$TARGET_USER"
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
  if ! command -v docker >/dev/null 2>&1; then
    brew install --cask docker
  fi
  if ! docker compose version >/dev/null 2>&1; then
    brew install --cask docker
  fi
  open -a Docker >/dev/null 2>&1 || true
  for attempt in $(seq 1 90); do
    docker info >/dev/null 2>&1 && break
    [ "$attempt" -lt 90 ] || die "Docker Desktop did not start. Open Docker Desktop, complete its first-run setup, and rerun the installer."
    sleep 2
  done
  docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is unavailable in Docker Desktop."
}

case "$(uname -s)" in
  Linux) install_linux_dependencies ;;
  Darwin) install_macos_dependencies ;;
  *) die "Unsupported operating system." ;;
esac

docker_cli() {
  if docker info >/dev/null 2>&1; then
    docker "$@"
  elif [ "$TARGET_USER" != "root" ] && command -v sudo >/dev/null 2>&1; then
    sudo docker "$@"
  else
    die "Docker daemon is unavailable. Check: systemctl status docker"
  fi
}

compose() {
  docker_cli compose --env-file "$ENV_FILE" -f "$APP/compose.yaml" --project-directory "$APP" "$@"
}

say "Preparing application directory: $APP"
mkdir -p "$ROOT"
if [ ! -d "$APP/.git" ]; then
  [ ! -e "$APP" ] || die "$APP exists but is not a Git checkout. Move it aside before installing."
  git clone "$REPO_URL" "$APP" || die "Unable to clone the APTT repository."
else
  git -C "$APP" pull --ff-only || die "Unable to update the existing checkout (local changes or divergent history)."
fi

mkdir -p "$APP/bin" "$APP/input" "$APP/data"
if [ ! -f "$ENV_FILE" ]; then
  POSTGRES_PASSWORD="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
  APTT_API_TOKEN="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
  cat > "$ENV_FILE" <<EOF
POSTGRES_DB=aptt
POSTGRES_USER=aptt
POSTGRES_PASSWORD=$POSTGRES_PASSWORD
APTT_API_TOKEN=$APTT_API_TOKEN
APTT_PORT=8765
APTT_WORKER_CONCURRENCY=1
EOF
  chmod 600 "$ENV_FILE"
fi

cat > "$LAUNCHER" <<'LAUNCHER_EOF'
#!/usr/bin/env bash
set -Eeuo pipefail
SELF="$(readlink -f -- "${BASH_SOURCE[0]}")"
APP="$(cd -- "$(dirname -- "$SELF")/.." && pwd)"
ENV_FILE="$APP/.env"

docker_cli() {
  if docker info >/dev/null 2>&1; then
    docker "$@"
  else
    sudo docker "$@"
  fi
}
compose() {
  docker_cli compose --env-file "$ENV_FILE" -f "$APP/compose.yaml" --project-directory "$APP" "$@"
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  compose run --build --no-deps --rm cli "$@"
  exit $?
fi

compose up --build -d postgres api worker
compose run --rm --no-deps cli "$@"
LAUNCHER_EOF
chmod 755 "$LAUNCHER"

if [ "$TARGET_USER" != "root" ]; then
  run_privileged chown -R "$TARGET_USER":"$(id -gn "$TARGET_USER")" "$ROOT"
fi
mkdir -p "$TARGET_HOME/.local/bin"
ln -sfn "$LAUNCHER" "$TARGET_HOME/.local/bin/aptt"
run_privileged ln -sfn "$LAUNCHER" "$GLOBAL_BIN"

say "Building images, applying PostgreSQL migrations, and starting APTT services."
compose up --build -d postgres api worker

say "Waiting for the API health check."
for attempt in $(seq 1 90); do
  if curl --silent --show-error --fail http://127.0.0.1:8765/health >/dev/null 2>&1; then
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
compose run --build --no-deps --rm cli --help >/dev/null || die "CLI smoke test failed."

say "Installation completed."
say "Run these commands in this terminal: aptt --help"
say "Then try: aptt tools list"
if [ "$TARGET_USER" != "root" ]; then
  say "$TARGET_USER was added to the docker group. The installer uses sudo for Docker until the next login; after logging in again, Docker can be used without sudo."
fi
say "Application data: $APP"
say "PostgreSQL data is stored in the Docker volume aptt-postgres-data."
