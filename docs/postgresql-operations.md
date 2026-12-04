# PostgreSQL operations

APTT stores all persistent application state in PostgreSQL. Backups contain scan
findings, asset details, engagement metadata, and operator decisions; protect them
like assessment evidence.

## Docker Compose backup

Create a private backup directory and stream a custom-format dump from the database
container:

```bash
mkdir -p backups
chmod 700 backups
docker compose exec -T postgres sh -c \
  'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' \
  > "backups/aptt-$(date -u +%Y%m%dT%H%M%SZ).dump"
```

Check that the dump is non-empty and record its SHA-256 checksum:

```bash
test -s backups/aptt-YYYYMMDDTHHMMSSZ.dump
sha256sum backups/aptt-YYYYMMDDTHHMMSSZ.dump
```

Store the dump and checksum outside the Docker host. Do not commit backups to Git.

## Restore a Compose backup

Restore is destructive to the current database. Stop API and CLI workloads first,
choose the intended dump explicitly, and keep a separate copy of the current data:

```bash
docker compose stop api
docker compose exec -T postgres sh -c \
  'pg_restore --clean --if-exists --no-owner -U "$POSTGRES_USER" -d "$POSTGRES_DB"' \
  < backups/aptt-YYYYMMDDTHHMMSSZ.dump
docker compose run --rm migrate
docker compose up -d api
```

After restoration, verify the migration version, projects, engagements, report
counts, and a sample of saved reports before resuming assessment work. Keep the
pre-restore backup until verification is complete.

## Native PostgreSQL

Use PostgreSQL's `pg_dump` and `pg_restore` with the same database name and
credentials referenced by `APTT_DATABASE_URL`. Prefer custom-format dumps (`-Fc`)
so individual objects can be inspected or selectively restored.

## Operational notes

- The named Docker volume `aptt-postgres-data` is persistent but is not a backup.
- Do not use `docker compose down -v` unless intentionally deleting all APTT data.
- Keep PostgreSQL credentials and `APTT_API_TOKEN` out of source control and logs.
- The Compose API port is published on host loopback only; do not broaden the binding
  without TLS termination and full remote-access controls.
- A separate worker service is intentionally not present until the persistent Task
  Manager and event orchestration are implemented.
