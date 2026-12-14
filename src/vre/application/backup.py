"""Safe PostgreSQL logical backup support for workspace administration."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

from sqlalchemy.engine import make_url


class BackupError(RuntimeError):
    """Raised when a database backup cannot be created safely."""


def create_postgres_backup(
    destination: str | Path,
    database_url: str,
    *,
    executable: str | None = None,
    runner: Any = subprocess.run,
) -> Path:
    """Create a custom-format pg_dump without exposing credentials in argv."""
    target = Path(destination).expanduser()
    if not str(destination).strip():
        raise BackupError("Choose a destination path for the backup.")
    if target.exists():
        raise BackupError(f"Backup destination already exists: {target}")
    if not database_url:
        raise BackupError("APTT_DATABASE_URL is not configured.")
    try:
        url = make_url(database_url)
    except (TypeError, ValueError) as exc:
        raise BackupError("The configured database URL is invalid.") from exc
    if not url.drivername.startswith("postgresql"):
        raise BackupError("Only PostgreSQL database backups are supported.")
    if not url.database:
        raise BackupError("The database URL does not include a database name.")
    command_name = executable or shutil.which("pg_dump")
    if not command_name:
        raise BackupError("pg_dump was not found. Install PostgreSQL client tools.")
    target.parent.mkdir(parents=True, exist_ok=True)
    command = [
        command_name,
        "--format=custom",
        "--no-owner",
        "--no-acl",
        "--file",
        str(target),
    ]
    if url.host:
        command.extend(("--host", url.host))
    if url.port:
        command.extend(("--port", str(url.port)))
    if url.username:
        command.extend(("--username", url.username))
    command.append(url.database)
    environment = os.environ.copy()
    if url.password is not None:
        environment["PGPASSWORD"] = url.password
    sslmode = url.query.get("sslmode")
    if isinstance(sslmode, str):
        environment["PGSSLMODE"] = sslmode
    completed = False
    try:
        result = runner(
            command,
            env=environment,
            capture_output=True,
            text=True,
            check=False,
            timeout=600,
        )
        if result.returncode != 0:
            detail = (result.stderr or "pg_dump failed").strip()
            raise BackupError(f"Database backup failed: {detail[:1000]}")
        if not target.is_file() or target.stat().st_size == 0:
            raise BackupError("pg_dump completed without producing a backup file.")
        if os.name != "nt":
            target.chmod(0o600)
        completed = True
        return target.resolve()
    except (OSError, subprocess.SubprocessError) as exc:
        raise BackupError(f"Could not run pg_dump: {exc}") from exc
    finally:
        if not completed and target.exists():
            target.unlink()


def verify_postgres_backup(
    source: str | Path,
    *,
    executable: str | None = None,
    runner: Any = subprocess.run,
) -> Path:
    """Verify a custom-format dump's archive directory using pg_restore --list."""
    archive = Path(source).expanduser()
    if not archive.is_file() or archive.stat().st_size == 0:
        raise BackupError(f"Backup file does not exist or is empty: {archive}")
    command_name = executable or shutil.which("pg_restore")
    if not command_name:
        raise BackupError("pg_restore was not found. Install PostgreSQL client tools.")
    try:
        result = runner(
            [command_name, "--list", str(archive)],
            capture_output=True,
            text=True,
            check=False,
            timeout=120,
        )
        if result.returncode != 0:
            detail = (result.stderr or "pg_restore could not read the archive").strip()
            raise BackupError(f"Backup verification failed: {detail[:1000]}")
    except (OSError, subprocess.SubprocessError) as exc:
        raise BackupError(f"Could not verify the backup: {exc}") from exc
    return archive.resolve()
