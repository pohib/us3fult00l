# PostgreSQL migration foundation

APTT now uses PostgreSQL as its only supported runtime database. The application
storage layer and persistent external-source response cache use SQLAlchemy 2.1 and
Psycopg 3; Alembic owns schema creation and updates. The Compose deployment uses
PostgreSQL 19.0. SQLite is rejected at runtime except as a read-only legacy-import source.

## Current database stack

The current baseline uses these stable releases, verified against the upstream
release pages on 2026-12-04:

- Python runtime image: 3.15
- PostgreSQL server: 19.0
- SQLAlchemy: 2.1.9
- Alembic: 1.20.1
- Psycopg: 3.3.9

The main application and development dependencies in `pyproject.toml` were also
raised to current stable release lines. Compatible upper bounds prevent an
unreviewed major/minor API jump; CI is the gate for subsequent dependency updates.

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

The migration environment rejects non-PostgreSQL URLs. The initial revision establishes the persistent PostgreSQL schema; subsequent
revisions add Scope policy history/decisions, Task Manager state, task events, and
related constraints/indexes. The schema uses PostgreSQL JSONB, timezone-aware
timestamps, foreign keys, identity-backed report IDs, and database-enforced
immutability for selected audit/history records. Migration `0055_postgresql_source_cache`
adds the TTL-indexed `source_cache` table used by NVD, CISA KEV, OSV and GitHub
Security Advisory response caching; cache payloads are stored as JSONB and expired
rows are pruned on writes.

## CI coverage

The `postgres-schema` job starts a real PostgreSQL 19.0 service, applies all Alembic
revisions, downgrades to the base revision, and reapplies the head revision. This
verifies the migration against PostgreSQL rather than relying on SQLite behavior.

## Current migration boundary

Current migration follow-up work remains:

1. expand the one-time importer tests to cover every supported historical SQLite schema and interruption/retry procedures;
2. add PostgreSQL concurrency, rollback, migration-interruption, and automated backup/restore tests;
3. strengthen abrupt Worker/process recovery and validate schema compatibility across supported upgrades;
4. complete secure remote API transport, authenticated user/project authorization, and token rotation;
5. retain the documented operational recovery process and add tested automated backup/restore workflows.

No existing SQLite data is deleted or modified by these Alembic migrations. The
current background Worker is PostgreSQL-backed and executes the bounded Nmap
task path; see [Worker operations](worker-operations.md) for its lifecycle and
[PostgreSQL operations](postgresql-operations.md) for backup/restore procedures.


## One-time import of existing SQLite history

The importer is available as `aptt-import-sqlite`. First create a PostgreSQL database,
apply the Alembic schema, and point `APTT_DATABASE_URL` at it. Keep the SQLite file
unchanged as a backup.

```bash
export APTT_DATABASE_URL='postgresql+psycopg://aptt:password@localhost:5432/aptt'
alembic upgrade head

# Inspect the source and record counts without writing.
aptt-import-sqlite ./data/aptt.db --dry-run

# Import all recognized workspace, report, and recommendation records.
aptt-import-sqlite ./data/aptt.db
```

The importer opens SQLite in read-only mode and refuses to merge into non-empty
PostgreSQL tables. All imported records are written in one PostgreSQL transaction;
any error rolls the transaction back. It preserves report IDs and resets the
PostgreSQL identity sequence. Verify the printed table counts and application-level
history before retaining or retiring the source file. Do not run the importer against
a database that already contains APTT workspace/report data.
