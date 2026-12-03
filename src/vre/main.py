"""CLI entry point."""

import uvicorn

from vre.config import settings


def run() -> None:
    uvicorn.run(
        "vre.api.app:app",
        host=settings.host,
        port=settings.port,
        log_level=settings.log_level.lower(),
    )


if __name__ == "__main__":
    run()
