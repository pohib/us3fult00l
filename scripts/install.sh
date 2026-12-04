#!/usr/bin/env bash
set -euo pipefail

REPO_URL="https://github.com/pohib/us3fult00l.git"
ROOT="${XDG_DATA_HOME:-$HOME/.local/share}/aptt"
APP="$ROOT/app"
BIN="${HOME}/.local/bin"
ENV_FILE="$APP/.env"

say_error() { printf 'APTT installer: %s\n' "$*" >&2; }
is_root() { [ "$(id -u)" -eq 0 ]; }

run_privileged() {
  if is_root; then
    "$@"
  elif command -v sudo >/dev/null 2>&1; then
    sudo "$@"
  else
    say_error "This step needs root privileges. Run the installer as root or install dependencies manually."
    return 1
  fi
}

install_linux_dependencies() {
  local distro_id="" packages=() need_apt=0
  if [ -r /etc/os-release ]; then
    . /etc/os-release
    distro_id="${ID:-}"
  fi

  command -v apt-get >/dev/null 2>&1 || {
    say_error "Automatic dependency installation is currently supported on Debian/Kali/Ubuntu. Install Git, Docker Engine and the Docker Compose v2 plugin, then rerun."
    return 1
  }

  command -v git >/dev/null 2>&1 || { packages+=(git); need_apt=1; }
  command -v docker >/dev/null 2>&1 || { packages+=(docker.io); need_apt=1; }

  if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
    case "$distro_id" in
      kali) packages+=(docker-compose) ;;
      ubuntu) packages+=(docker-compose-v2) ;;
      debian) packages+=(docker-compose) ;;
      *) packages+=(docker-compose) ;;
    esac
    need_apt=1
  fi

  if [ "$need_apt" -eq 1 ]; then
    say_error "Installing missing system packages: ${packages[*]}"
    run_privileged apt-get update
    run_privileged apt-get install -y "${packages[@]}"
  fi

  command -v git >/dev/null 2>&1 || {
    say_error "Git is still unavailable after package installation."
    return 1
  }
  command -v docker >/dev/null 2>&1 || {
    say_error "Docker Engine is still unavailable after package installation."
    return 1
  }
  docker compose version >/dev/null 2>&1 || {
    say_error "Docker Compose v2 is unavailable. On Kali, install it with: sudo apt install docker-compose"
    return 1
  }

  if ! docker info >/dev/null 2>&1; then
    if command -v systemctl >/dev/null 2>&1; then
      say_error "Starting Docker service."
      run_privileged systemctl enable --now docker
    fi
  fi

  if ! docker info >/dev/null 2>&1; then
    say_error "Docker is installed, but the daemon is unavailable or this user cannot access it."
    if ! is_root; then
      say_error "For non-root use, add your account to the docker group with 'sudo usermod -aG docker $USER', then log out and back in. Docker-group membership grants root-equivalent privileges."
    else
      say_error "Check the service with: systemctl status docker"
    fi
    return 1
  fi
}

install_macos_dependencies() {
  if ! command -v git >/dev/null 2>&1; then
    if command -v brew >/dev/null 2>&1; then
      brew install git
    else
      say_error "Git is missing. Install Xcode Command Line Tools or Homebrew Git."
      return 1
    fi
  fi
  if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
    say_error "Install and start Docker Desktop for Mac (it provides Docker Engine and Compose v2), then rerun this installer."
    return 1
  fi
  docker info >/dev/null 2>&1 || {
    say_error "Docker Desktop is installed but its engine is not running. Start it and retry."
    return 1
  }
}

case "$(uname -s)" in
  Linux) install_linux_dependencies ;;
  Darwin) install_macos_dependencies ;;
  *) say_error "Unsupported operating system."; exit 1 ;;
esac

mkdir -p "$ROOT" "$BIN"
if [ ! -d "$APP/.git" ]; then
  rm -rf "$APP"
  git clone "$REPO_URL" "$APP"
else
  git -C "$APP" pull --ff-only
fi

if [ ! -f "$ENV_FILE" ]; then
  POSTGRES_PASSWORD="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \\n')"
  APTT_API_TOKEN="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \\n')"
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

mkdir -p "$APP/input" "$APP/data"
cat > "$BIN/aptt" <<'LAUNCHER'
#!/usr/bin/env bash
set -euo pipefail
APP="${XDG_DATA_HOME:-$HOME/.local/share}/aptt/app"
COMPOSE=(docker compose -f "$APP/compose.yaml" --project-directory "$APP")

# Help is independent of PostgreSQL/API/Worker: build and run only the CLI.
if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  exec "${COMPOSE[@]}" run --build --no-deps --rm cli "$@"
fi

"${COMPOSE[@]}" up --build -d postgres api worker
exec "${COMPOSE[@]}" run --rm cli "$@"
LAUNCHER
chmod +x "$BIN/aptt"

case ":$PATH:" in
  *":$BIN:"*) ;;
  *) echo "Add $BIN to PATH. For Zsh: echo 'export PATH=\"$BIN:\$PATH\"' >> ~/.zshrc" ;;
esac
echo "APTT installed. Run: aptt --help"
echo "The first normal invocation builds images and starts PostgreSQL, API and Worker."
