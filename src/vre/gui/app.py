"""Native PySide6 GUI entry point."""

from __future__ import annotations

import sys


def run() -> None:
    try:
        from PySide6.QtWidgets import QApplication, QInputDialog, QLineEdit
    except ImportError as exc:
        raise SystemExit(
            "APTT GUI requires PySide6. Install it with: pip install "
            "'automated-penetration-testing-toolkit[gui]'"
        ) from exc

    from vre.config import settings
    from vre.gui.window import MainWindow

    application = QApplication(sys.argv)
    application.setApplicationName("APTT")
    application.setOrganizationName("APTT")

    token = settings.api_token
    if not token:
        token, accepted = QInputDialog.getText(
            None,
            "APTT API connection",
            "Bearer API token:",
            QLineEdit.EchoMode.Password,
        )
        if not accepted:
            return

    api_host = "127.0.0.1" if settings.host in {"0.0.0.0", "::"} else settings.host
    base_url = f"http://{api_host}:{settings.port}"
    window = MainWindow(base_url=base_url, token=token)
    window.show()
    sys.exit(application.exec())


if __name__ == "__main__":
    run()
