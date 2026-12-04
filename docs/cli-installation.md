# Install and use the APTT command

The installer adds a shell command named `aptt`. You do not need to type
`docker compose` for normal CLI use. Docker remains the local runtime for
PostgreSQL, API, and the background Worker; the launcher starts those services
and forwards all arguments to the CLI container.

## Windows 10/11 (PowerShell)

Requirements: Git for Windows and Docker Desktop with its engine running.
Docker Desktop includes Docker Compose v2.

From the repository checkout:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\install.ps1
```

The installer places the launcher at `%LOCALAPPDATA%\APTT\bin\aptt.cmd`,
adds that directory to the user PATH, clones/updates the application at
`%LOCALAPPDATA%\APTT\app`, and creates a local `.env` with generated
credentials. Open a new terminal after installation.

## Kali Linux

The Linux installer can install missing dependencies from Kali's APT
repositories. On Kali it uses the package names `docker.io` (Docker Engine)
and `docker-compose` (Compose v2 plugin), not `docker-compose-v2`.

Run from the repository checkout:

```bash
bash scripts/install.sh
```

The installer checks for Git, Docker Engine, and `docker compose`. If a
dependency is missing, it runs `apt-get update` and installs the required
packages. It also enables and starts the Docker service when systemd is
available. If the installer is not running as root, it uses `sudo` for
system package installation.

If Docker is already installed but your account cannot access its daemon, the
installer reports the required permission step. Adding a user to the `docker`
group grants root-equivalent privileges; log out and back in after making that
choice.

The launcher is installed at `~/.local/bin/aptt`. If that directory is not in
PATH, add it to Zsh:

```bash
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc
source ~/.zshrc
```

Do not source `.bashrc` from Zsh.

## Other Linux distributions and macOS

On Debian/Ubuntu, the installer selects the distribution package for Compose
v2 (`docker-compose` on Debian, `docker-compose-v2` on Ubuntu). Automatic
package installation is currently supported on APT-based Linux distributions.
On macOS, install and start Docker Desktop; the installer can install Git with
Homebrew if needed.

## Daily use

After installation, use APTT directly:

```bash
aptt --help
aptt tools list
aptt projects create --name "My lab"
aptt engagements --help
aptt tasks --help
```

Help commands build and run only the CLI container; they do not start
PostgreSQL, API, or Worker. The first normal command builds the images and
starts PostgreSQL, API, and Worker in the background. Later invocations reuse
them. CLI arguments are forwarded to the containerized CLI.

To stop background services:

```bash
docker compose -f "$HOME/.local/share/aptt/app/compose.yaml" --project-directory "$HOME/.local/share/aptt/app" down
```

On Windows, use the corresponding path under `%LOCALAPPDATA%\APTT\app`.

## Notes

- Docker must be running for normal APTT operations. The installer hides
  Docker Compose commands during normal use; it does not remove Docker as a
  runtime dependency.
- The current Worker executes supported Nmap tasks only. Other tools in the
  catalog are not yet executable adapters.
- Configuration and generated credentials live in the installation's
  `.env`. Do not publish this file or share its API token/database password.
- To update the checkout, rerun the installer. It performs a fast-forward-only
  Git pull and preserves the existing `.env` and database volume.
