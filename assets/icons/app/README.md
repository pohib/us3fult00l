# Application icon

The application logo is stored here and is the canonical source for app branding:

- `aptt.svg` — vector source used by the desktop GUI and included in Python wheels.
- `aptt-256.png`, `aptt-512.png`, `aptt-1024.png` — raster variants for Linux/Kali launchers and other platform packaging.
- `aptt.ico` — Windows icon resource for future native executable/shortcut packaging.

The desktop GUI resolves the SVG from the installed package first and falls back to this directory in a source checkout. UI navigation/action icons are a separate set in `assets/icons/ui/`.
