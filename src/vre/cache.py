"""PostgreSQL-backed persistent cache for external vulnerability-source responses."""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime
from functools import lru_cache
from typing import Any

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError

from vre.config import settings


@lru_cache(maxsize=4)
def _cache_engine_for_url(database_url: str) -> Engine:
    """Create a pooled PostgreSQL engine; SQLite is not a runtime cache backend."""
    if not database_url.startswith(("postgresql://", "postgresql+psycopg://")):
        raise ValueError(
            "APTT source cache requires PostgreSQL. Configure APTT_DATABASE_URL."
        )
    engine_url = (
        database_url.replace("postgresql://", "postgresql+psycopg://", 1)
        if database_url.startswith("postgresql://")
        else database_url
    )
    return create_engine(
        engine_url,
        pool_pre_ping=True,
        pool_size=2,
        max_overflow=2,
        pool_recycle=1800,
    )


def _current_time(now: float | None) -> datetime:
    timestamp = time.time() if now is None else now
    return datetime.fromtimestamp(timestamp, tz=UTC)


def get_cached_payload(key: str, *, now: float | None = None) -> Any | None:
    """Return a cached JSONB payload if its PostgreSQL TTL has not expired."""
    try:
        current_time = _current_time(now)
        engine = _cache_engine_for_url(settings.database_url)
        with engine.begin() as connection:
            row = connection.execute(
                text(
                    "SELECT expires_at, payload FROM source_cache "
                    "WHERE cache_key = :cache_key"
                ),
                {"cache_key": key},
            ).mappings().first()
            if row is None:
                return None
            if row["expires_at"] <= current_time:
                connection.execute(
                    text("DELETE FROM source_cache WHERE cache_key = :cache_key"),
                    {"cache_key": key},
                )
                return None
            return row["payload"]
    except (OSError, SQLAlchemyError, TypeError, ValueError):
        return None


def set_cached_payload(
    key: str,
    payload: Any,
    ttl_seconds: int,
    *,
    now: float | None = None,
) -> None:
    """Persist a JSON-compatible payload in PostgreSQL with a positive TTL."""
    try:
        current_time = _current_time(now)
        expires_at = datetime.fromtimestamp(
            current_time.timestamp() + max(int(ttl_seconds), 1),
            tz=UTC,
        )
        serialized = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        engine = _cache_engine_for_url(settings.database_url)
        with engine.begin() as connection:
            connection.execute(
                text("DELETE FROM source_cache WHERE expires_at <= :now"),
                {"now": current_time},
            )
            connection.execute(
                text(
                    """
                    INSERT INTO source_cache (cache_key, expires_at, payload)
                    VALUES (:cache_key, :expires_at, CAST(:payload AS JSONB))
                    ON CONFLICT (cache_key) DO UPDATE SET
                        expires_at = EXCLUDED.expires_at,
                        payload = EXCLUDED.payload
                    """
                ),
                {
                    "cache_key": key,
                    "expires_at": expires_at,
                    "payload": serialized,
                },
            )
    except (OSError, SQLAlchemyError, TypeError, ValueError):
        # Source caching is an optimization and must never break scan analysis.
        return
