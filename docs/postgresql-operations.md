# PostgreSQL operations

APTT stores all persistent application state in PostgreSQL. Backups contain scan
findings, project/engagement metadata, task history, artifacts, and operator
decisions; protect them like assessment evidence.

## Select the installed Compose project

On Kali/Linux, the default installation is under
~/.local/share/aptt/app (or $XDG_DATA_HOME/aptt/app). If installed as root,
use /root/.local/share/aptt/app.

~~~bash
APP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/aptt/app"
cd "$APP_DIR"

dc() {
  docker compose --env-file "$APP_DIR/.env" \
    -f "$APP_DIR/compose.yaml" --project-directory "$APP_DIR" "$@"
}

dc ps
~~~

The Compose project contains PostgreSQL, the one-shot Alembic migration
service, the API, the Nmap-enabled Worker, and the on-demand CLI service.
The migration service runs during installation/update; ordinary aptt
commands do not rerun it.

## Create a backup

Create a private backup directory and stream a custom-format dump from the
database container:

~~~bash
mkdir -p backups
chmod 700 backups
dc exec -T postgres sh -c \
  'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' \
  > "backups/aptt-$(date -u +%Y%m%dT%H%M%SZ).dump"
~~~

Check that the dump is non-empty and record its SHA-256 checksum:

~~~bash
test -s backups/aptt-YYYYMMDDTHHMMSSZ.dump
sha256sum backups/aptt-YYYYMMDDTHHMMSSZ.dump
~~~

Store the dump and checksum outside the Docker host. Do not commit backups to Git.
The named Docker volume is persistent storage, not a backup.

## Restore a Compose backup

Restore is destructive to the current database. Stop API and Worker workloads
first, choose the intended dump explicitly, and keep a separate copy of the
current data:

~~~bash
dc stop api worker
dc exec -T postgres sh -c \
  'pg_restore --clean --if-exists --no-owner -U "$POSTGRES_USER" -d "$POSTGRES_DB"' \
  < backups/aptt-YYYYMMDDTHHMMSSZ.dump
dc run --rm migrate
dc up -d api worker
~~~

After restoration, verify the migration version, projects, engagements, report
counts, task history, and a sample of saved artifacts before resuming assessment
work. Keep the pre-restore backup until verification is complete.

## Recover a PostgreSQL password mismatch without deleting data

If logs report password authentication failed for user aptt, the
POSTGRES_PASSWORD in .env may not match the password already stored for the
PostgreSQL role in the persistent volume. This can happen when .env is
replaced while the existing volume is retained.

**Do not run docker compose down -v and do not delete the volume.** First
make a database backup if PostgreSQL is accessible. Then align the existing
role password with the value in the current .env file:

~~~bash
set -a
. ./.env
set +a

dc exec -T -e APTT_NEW_DB_PASSWORD="$POSTGRES_PASSWORD" postgres sh -ec \
  'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "ALTER ROLE \"$POSTGRES_USER\" WITH PASSWORD '\''$APTT_NEW_DB_PASSWORD'\'';"'
~~~

This command changes the PostgreSQL role password; it does not recreate the
database or remove stored records. Do not paste the password into support
messages or terminal transcripts. Then retry the migration and start:

~~~bash
dc run --rm migrate
dc up -d api worker
dc ps
~~~

If PostgreSQL itself is not accepting local administrative connections, stop
and diagnose the database before changing credentials or volumes. The
installer does not rotate an existing database password automatically.

## Native PostgreSQL

Use PostgreSQL's pg_dump and pg_restore with the same database name and
credentials referenced by APTT_DATABASE_URL. Prefer custom-format dumps
(-Fc) so individual objects can be inspected or selectively restored.

## Operational notes

- The named Docker volume aptt-postgres-data survives ordinary container
  recreation and installer updates, but is not a backup.
- Never use docker compose down -v during an update or routine diagnosis;
  that removes the persistent PostgreSQL volume.
- Keep PostgreSQL credentials and APTT_API_TOKEN out of source control and
  logs.
- The API is published on host loopback only. Docker-bridge requests require
  the configured bearer token; do not broaden the binding without TLS
  termination and complete remote-access controls.
- The Worker currently executes the bounded Nmap quick_tcp task path and
  authorized per-port service detection. Other catalogued tools are not yet
  executable Worker integrations.
