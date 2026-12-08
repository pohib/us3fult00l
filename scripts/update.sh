#!/usr/bin/env bash
# Update an existing APTT checkout and re-provision its runtime.
set -Eeuo pipefail

say() { printf '[APTT] %s\n' "$*"; }
die() { printf '[APTT] ERROR: %s\n' "$*" >&2; exit 1; }

home_of() {
  local account="$1" home=""
  if command -v getent >/dev/null 2>&1; then
    home="$(getent passwd "$account" | cut -d: -f6)"
  fi
  if [ -z "$home" ]; then home="$(eval echo "~$account")"; fi
  printf '%s' "$home"
}

main() {
  local checkout="" src="\${BASH_SOURCE[0]:-}"
  if [ -n "$src" ] && [ -f "$src" ]; then
    local candidate
    candidate="$(cd -P -- "$(dirname -- "$src")/.." >/dev/null 2>&1 && pwd || true)"
    if [ -n "$candidate" ] && [ -d "$candidate/.git" ] && [ -f "$candidate/compose.yaml" ]; then
      checkout="$candidate"
    fi
  fi

  local invoking_user="\${SUDO_USER:-$(id -un)}" app
  if [ -n "\${APTT_APP_DIR:-}" ]; then
    app="$APTT_APP_DIR"
  elif [ -n "$checkout" ]; then
    app="$checkout"
  else
    local user_home
    user_home="$(home_of "$invoking_user")"
    [ -n "$user_home" ] || die "Cannot determine home directory for $invoking_user."
    app="\${XDG_DATA_HOME:-$user_home/.local/share}/aptt/app"
  fi

  [ -d "$app/.git" ] || die "No APTT Git checkout found at $app. Use install.sh for a first-time installation."
  [ -f "$app/scripts/install.sh" ] || die "Installer is missing from $app."
  command -v git >/dev/null 2>&1 || die "Git is required to update APTT."

  say "Updating checkout: $app"
  if ! git -c safe.directory="$app" -C "$app" pull --ff-only; then
    die "Update failed. Resolve local changes or divergent history; no local changes were overwritten."
  fi
  say "Updated to commit: $(git -c safe.directory="$app" -C "$app" rev-parse --short HEAD)"

  APTT_APP_DIR="$app" bash "$app/scripts/install.sh"
}

main "$@"
