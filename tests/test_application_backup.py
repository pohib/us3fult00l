from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from vre.application.backup import (
    BackupError,
    create_postgres_backup,
    verify_postgres_backup,
)


def test_postgres_backup_keeps_password_out_of_process_arguments(tmp_path: Path) -> None:
    destination = tmp_path / "workspace.dump"
    observed = {}

    def runner(command, *, env, **_kwargs):
        observed["command"] = command
        observed["env"] = env
        Path(command[command.index("--file") + 1]).write_bytes(b"custom-format-dump")
        return SimpleNamespace(returncode=0, stderr="")

    result = create_postgres_backup(
        destination,
        "postgresql+psycopg://backup_user:secret-value@db.example:5433/aptt?sslmode=require",
        executable="pg_dump",
        runner=runner,
    )

    assert result == destination
    assert destination.read_bytes() == b"custom-format-dump"
    assert "secret-value" not in " ".join(observed["command"])
    assert observed["env"]["PGPASSWORD"] == "secret-value"
    assert observed["env"]["PGSSLMODE"] == "require"
    assert "--format=custom" in observed["command"]


def test_postgres_backup_removes_partial_output_on_failure(tmp_path: Path) -> None:
    destination = tmp_path / "partial.dump"

    def runner(command, **_kwargs):
        Path(command[command.index("--file") + 1]).write_bytes(b"partial")
        return SimpleNamespace(returncode=1, stderr="permission denied")

    with pytest.raises(BackupError, match="permission denied"):
        create_postgres_backup(
            destination,
            "postgresql://user:password@localhost/aptt",
            executable="pg_dump",
            runner=runner,
        )

    assert not destination.exists()


@pytest.mark.parametrize(
    ("destination_exists", "database_url", "message"),
    [
        (True, "postgresql://user@localhost/aptt", "already exists"),
        (False, "", "not configured"),
        (False, "sqlite:///aptt.db", "Only PostgreSQL"),
        (False, "postgresql://user@localhost", "database name"),
    ],
)
def test_postgres_backup_rejects_unsafe_or_unsupported_inputs(
    tmp_path: Path,
    destination_exists: bool,
    database_url: str,
    message: str,
) -> None:
    destination = tmp_path / "existing.dump"
    if destination_exists:
        destination.write_bytes(b"keep")
    with pytest.raises(BackupError, match=message):
        create_postgres_backup(
            destination,
            database_url,
            executable="pg_dump",
            runner=lambda *_args, **_kwargs: pytest.fail("pg_dump must not run"),
        )
    if destination_exists:
        assert destination.read_bytes() == b"keep"


def test_postgres_backup_verification_uses_pg_restore_list(tmp_path: Path) -> None:
    archive = tmp_path / "verified.dump"
    archive.write_bytes(b"custom-format-dump")
    calls = []

    def runner(command, **_kwargs):
        calls.append(command)
        return SimpleNamespace(returncode=0, stderr="")

    result = verify_postgres_backup(archive, executable="pg_restore", runner=runner)

    assert result == archive
    assert calls == [["pg_restore", "--list", str(archive)]]


def test_postgres_backup_verification_rejects_corrupt_archive(tmp_path: Path) -> None:
    archive = tmp_path / "corrupt.dump"
    archive.write_bytes(b"not-a-postgres-archive")

    with pytest.raises(BackupError, match="Backup verification failed"):
        verify_postgres_backup(
            archive,
            executable="pg_restore",
            runner=lambda *_args, **_kwargs: SimpleNamespace(
                returncode=1, stderr="unsupported version"
            ),
        )
