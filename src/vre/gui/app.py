"""Native PySide6 GUI entry point."""

from __future__ import annotations

import sys
from contextlib import ExitStack

from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication, QInputDialog, QLineEdit

from vre.config import settings
from vre.gui.icons import resolve_application_icon
from vre.gui.window import MainWindow


def run() -> None:
    application = QApplication(sys.argv)
    application.setApplicationName("APTT")
    application.setOrganizationName("APTT")

    # Keep extracted package resources alive for the lifetime of the Qt app.
    with ExitStack() as resources:
        icon_path = resolve_application_icon(resources)
        if icon_path:
            application_icon = QIcon(icon_path)
            application.setWindowIcon(application_icon)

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
        if icon_path:
            window.setWindowIcon(application.windowIcon())
        window.show()
        application.exec()


if __name__ == "__main__":
    run()
