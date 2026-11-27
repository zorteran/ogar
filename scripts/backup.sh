#!/usr/bin/env bash
# Backup of one OGAR instance: the database (pg_dump, custom format) and the evidence store.
#
#   scripts/backup.sh <target-dir> [--config config.yaml]
#
# Writes <target-dir>/ogar-backup-<UTC timestamp>/ with db.dump, evidence.tar and MANIFEST
# (sha256 of both, schema revision, row counts of the main tables). Nothing leaves the machine.
#
# pg_dump must match the server's major version. When PostgreSQL runs in a container, point
# PG_DUMP at it, e.g.   PG_DUMP="docker exec -i ogar-postgres-1 pg_dump" scripts/backup.sh /backups
# (the URL's host is then resolved INSIDE the container; set OGAR_BACKUP_DB_URL to override it).
#
# The database and the evidence store are copied one after the other, not atomically: run it
# while no mission is running, or accept that evidence written during the dump is in the tar
# but not referenced by the dump (harmless: the store is content-addressed).
set -euo pipefail
cd "$(dirname "$0")/.."

target="${1:?usage: scripts/backup.sh <target-dir> [--config config.yaml]}"
shift
config_args=()
if [[ "${1:-}" == "--config" ]]; then config_args=("${2:?--config needs a path}"); fi

read -r db_url evidence_root < <(uv run python - ${config_args[@]+"${config_args[@]}"} <<'PY'
import sys
from pathlib import Path
from ogar.config import load_settings
s = load_settings(Path(sys.argv[1]) if len(sys.argv) > 1 else None)
print(s.database.url.replace("+asyncpg", "", 1), Path(s.evidence.root).resolve())
PY
)
db_url="${OGAR_BACKUP_DB_URL:-$db_url}"
read -r -a pg_dump <<<"${PG_DUMP:-pg_dump}"

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
out="$target/ogar-backup-$stamp"
mkdir -p "$out"
umask 077

"${pg_dump[@]}" --format=custom --no-owner --no-privileges "$db_url" >"$out/db.dump"
[[ -s "$out/db.dump" ]] || { echo "pg_dump produced an empty file" >&2; exit 1; }
tar -cf "$out/evidence.tar" -C "$evidence_root" .

sha() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
{
  echo "created_utc: $stamp"
  echo "db.dump sha256: $(sha "$out/db.dump")"
  echo "evidence.tar sha256: $(sha "$out/evidence.tar")"
  echo "evidence_objects_in_tar: $(tar -tf "$out/evidence.tar" | grep -cv '/$' || true)"
  uv run python - "$db_url" <<'PY'
import asyncio, sys
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine
TABLES = ["operation", "mission", "graph_node", "query_ledger", "evidence_object", "audit_log",
          "agent_step", "action_request", "asset_fact", "finding_review"]
async def main() -> None:
    engine = create_async_engine(sys.argv[1].replace("postgresql://", "postgresql+asyncpg://", 1))
    async with engine.connect() as conn:
        rev = (await conn.execute(text("SELECT version_num FROM alembic_version"))).scalar()
        print(f"schema_revision: {rev}")
        for t in TABLES:
            n = (await conn.execute(text(f"SELECT count(*) FROM {t}"))).scalar()
            print(f"rows {t}: {n}")
    await engine.dispose()
asyncio.run(main())
PY
} >"$out/MANIFEST"
echo "backup written: $out"
cat "$out/MANIFEST"
