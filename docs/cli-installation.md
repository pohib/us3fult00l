# Install and use the APTT command

The installer adds a native shell command named `aptt`. You do not need to type
`docker compose` for normal CLI use. Docker remains the local runtime for
PostgreSQL, API, and the background Worker; the launcher starts those services
and forwards all arguments to the CLI container.

## Windows 10/11 (PowerShell)

Requirements: Git for Windows, Docker Desktop, and a running Docker engine.

From the repository checkout:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\install.ps1
```

Or run the installer directly from the repository after cloning it. It installs
the launcher at `%LOCALAPPDATA%\APTT\bin\aptt.cmd`, adds that directory to
the user PATH, clones/updates the application at
`%LOCALAPPDATA%\APTT\app`, and creates a local `.env` with generated
credentials. Open a new terminal after installation.

## Linux / macOS

Requirements: Git, Docker Engine/Desktop with Compose v2, and a running Docker
engine.

```bash
bash scripts/install.sh
```

The launcher is installed at `~/.local/bin/aptt`. Add that directory to PATH
if the installer reports it is missing.

## Daily use

After installation, use APTT directly:

```bash
aptt --help
aptt tools list
aptt projects create --name "My lab"
aptt engagements --help
aptt tasks --help
```

The first invocation builds the images and starts PostgreSQL, API, and Worker
in the background. Later invocations reuse them. CLI arguments are forwarded
unchanged to the containerized CLI.

To stop background services:

```bash
docker compose -f "$HOME/.local/share/aptt/app/compose.yaml" --project-directory "$HOME/.local/share/aptt/app" down
```

On Windows, use the corresponding path under `%LOCALAPPDATA%\APTT\app`.

## Notes

- Docker must be running. This installer intentionally hides Docker Compose
  commands during normal use; it does not remove Docker as a runtime dependency.
- The current Worker executes supported Nmap tasks only. Other tools in the
  catalog are not yet executable adapters.
- Configuration and generated credentials live in the installation's
  `.env`. Do not publish this file or share its API token/database password.
- To update the checkout, rerun the installer. It performs a fast-forward-only
  Git pull and preserves the existing `.env` and database volume.
