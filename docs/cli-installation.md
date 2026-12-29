# Install and use the APTT command

The installer provisions the local APTT runtime rather than merely creating a
shell alias. It installs or checks system dependencies, configures Docker,
clones or updates the application, generates credentials, builds the images,
applies PostgreSQL migrations, starts the API and Worker, waits for the API
health check, and runs a CLI smoke test.

After successful installation, the `aptt` command is available directly in
the terminal.

## Kali Linux

Run the installer from a checkout:

```bash
bash scripts/install.sh
```

Or install directly without manually cloning the repository:

```bash
curl -fsSL https://raw.githubusercontent.com/pohib/us3fult00l/main/scripts/install.sh | bash
```

The installer uses Kali's APT packages, including:

- `git`, `curl`, and `ca-certificates`;
- `docker.io` for Docker Engine;
- `docker-compose` for the `docker compose` Compose V2 command.

It enables and starts Docker through systemd (or the service command when
systemd is unavailable), adds a non-root installing account to the Docker
group, and creates a system-wide `/usr/local/bin/aptt` command. When the
current login session has not picked up the new Docker group membership, the
launcher uses `sudo docker` as a fallback. Docker-group membership is
root-equivalent.

The application checkout is stored under
`~/.local/share/aptt/app` (or `$XDG_DATA_HOME/aptt/app`). Database/API
credentials are generated in its `.env` file with restrictive permissions.
PostgreSQL data is stored in the persistent Docker volume
`aptt-postgres-data`.

## Debian and Ubuntu

The Linux installer also supports APT-based Debian and Ubuntu systems. It
selects the distribution Compose V2 package (`docker-compose` on Debian,
`docker-compose-v2` on Ubuntu), installs missing dependencies, configures
the Docker service, and performs the same initialization and health checks.

## Windows 10/11

Run PowerShell (Administrator may be required for Docker Desktop installation)
and execute:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
irm https://raw.githubusercontent.com/pohib/us3fult00l/main/scripts/install.ps1 | iex
```

The installer uses Windows Package Manager (`winget`) to install missing Git
for Windows and Docker Desktop. It starts Docker Desktop, waits for the engine,
creates the local configuration, builds the images, applies migrations,
starts services, verifies API health, and runs the CLI smoke test. It adds
`%LOCALAPPDATA%\APTT\bin` to the current user's PATH and updates the current
PowerShell process as well.

Docker Desktop's first-run WSL2 setup or a Windows restart may still be
required by the operating system. If the engine cannot start, the installer
stops and explains what must be completed before rerunning it.

## macOS

Install Homebrew first, then run:

```bash
bash scripts/install.sh
```

The installer installs missing Git/curl through Homebrew, installs Docker
Desktop when needed, starts it, waits for the engine, and then performs the
same APTT build, migration, service-health, and CLI checks. Docker Desktop may
require first-run user interaction.

## Daily use

```bash
aptt --help
aptt tools list
aptt projects list
aptt engagements list
```

For the complete Kali verification sequence, including parser, API, persistence,
Scope, recommendation, and Worker checks, see [testing-kali.md](testing-kali.md).

Bare `aptt` opens the interactive Operator Workspace when launched from a
terminal. The launcher allocates a Docker TTY and marks the request explicitly
for the container entry point. Non-interactive invocations and explicit
`aptt --help` continue to show command help without blocking.

Help commands run only the CLI container and do not start application services.
Normal commands quietly ensure PostgreSQL, API, and Worker are running before
executing the CLI. Compose lifecycle summaries are suppressed so they do not
interleave with command output. The launcher does not rebuild images or rerun
the one-shot migration service on every invocation; use `update.sh` after
pulling source changes to rebuild images and apply migrations.

To inspect services and logs:

```bash
docker compose -f "$HOME/.local/share/aptt/app/compose.yaml" --project-directory "$HOME/.local/share/aptt/app" ps
docker compose -f "$HOME/.local/share/aptt/app/compose.yaml" --project-directory "$HOME/.local/share/aptt/app" logs --tail=100
```

To stop services without deleting the database volume:

```bash
docker compose -f "$HOME/.local/share/aptt/app/compose.yaml" --project-directory "$HOME/.local/share/aptt/app" down
```

## Updating an existing installation

Linux and macOS updates use a dedicated script. It performs a fast-forward-only
Git update, refreshes the launcher, rebuilds images, applies migrations, and
restarts the API/Worker while preserving `.env` and the PostgreSQL volume:

```bash
cd ~/.local/share/aptt/app
bash scripts/update.sh
```

If APTT was installed as root, use `/root/.local/share/aptt/app`. The update
script refuses to overwrite local changes or divergent history. It never
deletes Docker volumes or resets the database.

`install.sh` is reserved for first-time installation and runtime
re-provisioning. It can be rerun against an existing checkout to repair
launcher/service setup, but it does not fetch newer source code.

For Windows, rerun the same PowerShell installer command to update an
existing installation. It performs a fast-forward-only Git update, refreshes
the launcher, rebuilds the Compose image, applies migrations, and preserves
the existing .env file and PostgreSQL volume. Do not remove the APTT directory
or Docker volume as part of an update.

For macOS, use the same `bash scripts/update.sh` command as Linux.

The Linux installer checks installed Debian packages through `dpkg-query`.
When all dependencies are already present, it skips `apt-get update`
entirely, so an unrelated broken third-party source (for example a ZeroTier
repository returning HTTP 451) does not block an ordinary APTT application
update. If a dependency is missing, APT still needs usable package indexes;
the installer does not silently disable or rewrite third-party repositories.

## Current implementation boundary

The installer prepares the runtime; it does not imply that every catalogued
security tool is executable. The Worker has five bounded scanner adapters
(Nmap, Subfinder, HTTPX, dnsx and Nuclei) plus a dedicated `poc_operator`
adapter for explicitly acknowledged Finding-linked PoC Tasks. Other catalog
entries may be catalog-only, import-only, analysis-only or operator-guidance-only.
Standalone PoCs execute locally and do not require a synthetic Engagement or Task.
