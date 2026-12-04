from __future__ import annotations

import os

import pytest
from sqlalchemy import create_engine, text

from vre.config import settings


@pytest.fixture(autouse=True)
def isolate_postgresql_database():
    """Give each test a clean PostgreSQL state after Alembic has applied the schema."""
    database_url = os.environ.get("APTT_DATABASE_URL", settings.database_url)
    if not database_url:
        pytest.skip("APTT_DATABASE_URL is required for PostgreSQL-backed tests")
    if not database_url.startswith(("postgresql://", "postgresql+psycopg://")):
        pytest.fail("Tests require PostgreSQL; SQLite is not a supported runtime backend")

    engine = create_engine(database_url, pool_pre_ping=True)
    with engine.begin() as connection:
        connection.execute(
            text(
                "TRUNCATE TABLE engagement_recommendations, "
                "engagement_recommendation_statuses, recommendation_statuses, "
                "reports, engagements, projects RESTART IDENTITY CASCADE"
            )
        )
    yield
    engine.dispose()
