# PostgreSQL migration foundation

APTT is moving to PostgreSQL as its only supported runtime database. The Alembic
baseline in this directory is the first implementation step; it does not mean
that the application storage layer has already been migrated.

## Run the schema migration

Set a PostgreSQL connection URL and apply the migration:

```powershell
$env:APTT_DATABASE_URL = "postgresql+psycopg://aptt:password@localhost:5432/aptt"
alembic upgrade head
```

On Linux/macOS:

```bash
export APTT_DATABASE_URL='postgresql+psycopg://aptt:password@localhost:5432/aptt'
alembic upgrade head
```

The migration environment rejects non-PostgreSQL URLs. The initial revision creates
the project, engagement, report, and recommendation tables with PostgreSQL JSONB,
timezone-aware timestamps, foreign keys, identity-backed report IDs, and indexes.

## CI coverage

The `postgres-schema` job starts a real PostgreSQL 16 service, applies the schema,
downgrades to the base revision, and reapplies the head revision. This verifies the
migration against PostgreSQL rather than relying on SQLite behavior.

## Current migration boundary

The existing `vre.storage` implementation is still SQLite-backed at this point.
Do not treat the new Alembic schema as an active application backend yet. The next
database work must:

1. replace direct `sqlite3` access with the SQLAlchemy 2.x PostgreSQL layer;
2. make `APTT_DATABASE_URL` mandatory and reject SQLite at application startup;
3. convert report and recommendation JSON serialization to PostgreSQL JSONB;
4. migrate storage tests to the PostgreSQL CI service;
5. add a one-time SQLite-to-PostgreSQL import utility for existing user data;
6. remove SQLite runtime defaults and SQLite-only migration behavior.

No existing SQLite data is deleted or modified by these Alembic migrations.
