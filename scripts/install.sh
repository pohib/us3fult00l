#!/usr/bin/env bash
set -euo pipefail

REPO_URL="https://github.com/pohib/us3fult00l.git"
ROOT="${XDG_DATA_HOME:-$HOME/.local/share}/aptt"
APP="$ROOT/app"
BIN="${HOME}/.local/bin"
ENV_FILE="$APP/.env"

command -v git >/dev/null 2>&1 || { echo "Git is required." >&2; exit 1; }
command -v docker >/dev/null 2>&1 || { echo "Docker Engine and Docker Compose are required." >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "Docker engine is not running. Start it and retry." >&2; exit 1; }

mkdir -p "$ROOT" "$BIN"
if [ ! -d "$APP/.git" ]; then
  rm -rf "$APP"
  git clone "$REPO_URL" "$APP"
else
  git -C "$APP" pull --ff-only
fi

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

mkdir -p "$APP/input" "$APP/data"
cat > "$BIN/aptt" <<'LAUNCHER'
#!/usr/bin/env bash
set -euo pipefail
APP="${XDG_DATA_HOME:-$HOME/.local/share}/aptt/app"
docker compose -f "$APP/compose.yaml" --project-directory "$APP" up -d postgres api worker
exec docker compose -f "$APP/compose.yaml" --project-directory "$APP" run --rm cli "$@"
LAUNCHER
chmod +x "$BIN/aptt"

case ":$PATH:" in
  *":$BIN:"*) ;;
  *) echo "Add $BIN to PATH, then open a new terminal." ;;
esac
echo "APTT installed. Run: aptt --help"
echo "The first invocation builds images and starts PostgreSQL, API and Worker."
