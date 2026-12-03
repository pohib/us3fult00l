"""Small persistent SQLite cache for external vulnerability-source responses."""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any

from vre.config import settings


def _cache_database_path() -> str:
    prefix = "sqlite:///"
    if not settings.database_url.startswith(prefix):
        raise ValueError("VRE source cache requires a SQLite database URL.")
    path = Path(settings.database_url[len(prefix):]).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    return str(path)


def get_cached_payload(key: str, *, now: float | None = None) -> Any | None:
    """Return a cached JSON-compatible payload if it has not expired."""
    try:
        with sqlite3.connect(_cache_database_path(), timeout=10) as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS source_cache (
                    cache_key TEXT PRIMARY KEY,
                    expires_at REAL NOT NULL,
                    payload TEXT NOT NULL
                )
                """
            )
            row = connection.execute(
                "SELECT expires_at, payload FROM source_cache WHERE cache_key = ?",
                (key,),
            ).fetchone()
            if row is None:
                return None
            current_time = time.time() if now is None else now
            if row[0] <= current_time:
                connection.execute("DELETE FROM source_cache WHERE cache_key = ?", (key,))
                return None
            return json.loads(row[1])
    except (OSError, sqlite3.Error, ValueError, json.JSONDecodeError):
        return None


def set_cached_payload(
    key: str,
    payload: Any,
    ttl_seconds: int,
    *,
    now: float | None = None,
) -> None:
    """Persist a JSON-compatible payload with a bounded positive TTL."""
    try:
        current_time = time.time() if now is None else now
        serialized = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        with sqlite3.connect(_cache_database_path(), timeout=10) as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS source_cache (
                    cache_key TEXT PRIMARY KEY,
                    expires_at REAL NOT NULL,
                    payload TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                INSERT INTO source_cache (cache_key, expires_at, payload)
                VALUES (?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    expires_at = excluded.expires_at,
                    payload = excluded.payload
                """,
                (key, current_time + max(ttl_seconds, 1), serialized),
            )
    except (OSError, sqlite3.Error, ValueError, TypeError):
        # Source caching is an optimization and must never break scan analysis.
        return
