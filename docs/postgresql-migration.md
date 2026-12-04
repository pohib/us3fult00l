# PostgreSQL migration foundation

APTT now uses PostgreSQL as its only supported runtime database. The application
storage layer uses SQLAlchemy 2.1 and Psycopg 3; Alembic owns schema creation and
updates. The Compose deployment uses PostgreSQL 19.0. SQLite is rejected at runtime.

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

Current migration follow-up work remains:

1. implement and verify a one-time SQLite-to-PostgreSQL import utility for existing user data;
2. add PostgreSQL concurrency, rollback, migration-interruption, backup, and restore tests;
3. add a restart-safe worker when Task Manager/orchestration is implemented;
4. complete secure remote API transport and user/project authorization;
5. document native PostgreSQL setup and Compose operations in detail.

No existing SQLite data is deleted or modified by these Alembic migrations.
