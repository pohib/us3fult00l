from __future__ import annotations

import os

import pytest
from sqlalchemy import create_engine, text

from vre.config import settings


@pytest.fixture(autouse=True)
def isolate_postgresql_database(request):
    """Reset PostgreSQL only for tests that exercise persisted application state."""
    persistence_modules = {
        "test_api",
        "test_cli",
        "test_cli_workspace",
        "test_storage",
        "test_finding_asset_links",
        "test_sqlite_import",
        "test_cache",
        "test_source_cache_integration",
    }
    if request.module.__name__ not in persistence_modules:
        yield
        return

    database_url = os.environ.get("APTT_DATABASE_URL", settings.database_url)
    if not database_url:
        pytest.fail("APTT_DATABASE_URL is required for PostgreSQL-backed tests")
    if not database_url.startswith(("postgresql://", "postgresql+psycopg://")):
        pytest.fail("Tests require PostgreSQL; SQLite is not a supported runtime backend")

    engine = create_engine(database_url, pool_pre_ping=True)
    with engine.begin() as connection:
        connection.execute(
            text(
                "TRUNCATE TABLE cwe_hypothesis_events, cwe_hypotheses, "
                "engagement_recommendations, "
                "engagement_recommendation_statuses, recommendation_statuses, "
                "reports, engagements, projects, source_cache RESTART IDENTITY CASCADE"
            )
        )
    yield
    engine.dispose()
