# APTT desktop GUI preview

The Windows and Kali Linux archives in the rolling **APTT GUI Preview (latest main)** GitHub Release package the current PySide6 desktop client. They are early preview builds for hands-on evaluation, not a complete or standalone APTT installation.

## Downloads

Open the [GUI Preview release](https://github.com/pohib/us3fult00l/releases/tag/gui-preview) and download the archive for your platform:

- **Windows x64:** `APTT-GUI-Windows-x64.zip`
- **Kali Linux x86_64:** `APTT-GUI-Kali-x86_64.tar.gz`

The release is refreshed automatically only after the main-branch CI pipeline, including tests and both GUI builds, succeeds.

## Backend requirement

The GUI is an API client. It does not bundle or start the backend services. Before launching it:

1. Install APTT using the normal [CLI installation guide](cli-installation.md).
2. Make sure the PostgreSQL, API, and Worker Compose services are running.
3. Launch the GUI from the APTT installation directory so that its existing `.env` file is loaded. The API token and API host/port can also be supplied through the `APTT_API_TOKEN`, `APTT_HOST`, and `APTT_PORT` environment variables.

The default local API endpoint is `http://127.0.0.1:8765`. The GUI asks for the API token if it is not present in the environment or the current directory's `.env` file.

### Windows

Extract `APTT-GUI-Windows-x64.zip`. In PowerShell, start the installed backend and launch the GUI from the installation directory:

```powershell
$install = Join-Path $env:LOCALAPPDATA "APTT\app"
Set-Location $install
docker compose --env-file .env -f compose.yaml --project-directory . up -d postgres api worker
& "$env:USERPROFILE\Downloads\APTT-GUI\APTT-GUI.exe"
```

Adjust the executable path if you extracted the archive elsewhere. If the GUI asks for a token, retrieve it from the installer's `.env` file without sharing it in screenshots or logs.

### Kali Linux

Extract the archive and launch it from the APTT installation directory:

```bash
tar -xzf APTT-GUI-Kali-x86_64.tar.gz
cd ~/.local/share/aptt/app
docker compose --env-file .env -f compose.yaml --project-directory . up -d postgres api worker
/path/to/extracted/APTT-GUI/APTT-GUI
```

Replace `/path/to/extracted` with the actual extraction directory. If the Qt platform plugin cannot initialize, ensure the Kali desktop session has its normal X11/Wayland and XCB runtime libraries installed.

## What is currently available

The GUI already contains the API-backed workspace navigation for:

- Dashboard
- Projects and Engagements
- Scope and Scope decisions
- Evidence and Assets
- Findings and Recommendations
- Tasks and Reports
- Timeline and Tools
- Knowledge Base

The presence of a page in the navigation does not mean every workflow on that page is complete. Some views and actions are still being implemented; a page may be read-only or expose only part of its intended functionality. The GUI is not yet a complete end-to-end pentesting workstation.

## Known boundaries

- The GUI connects to the local API; it does not connect directly to PostgreSQL.
- The API token is required. Keep it private.
- The API is published on loopback by the default Compose configuration.
- The Worker currently executes only the supported Nmap task paths; most catalogued tools are not executable integrations yet.
- The preview does not imply that every tool shown in the capability catalog is installed or integrated.
- The release is an unsigned development preview, not a production installer. Windows SmartScreen or endpoint protection may display warnings.
- The Linux archive is built on Ubuntu 22.04 to target a conservative glibc baseline and is intended for Kali Linux x86_64. It is not an ARM64 build.

## Reporting problems

When reporting a GUI issue, include the platform, release tag/commit, the page and action involved, and the relevant sanitized error message. Never include API tokens, passwords, private target data, or unredacted assessment evidence.
