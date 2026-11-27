#!/usr/bin/env bash
# Restore a backup made by scripts/backup.sh into an EMPTY database and evidence directory.
#
#   scripts/restore.sh <backup-dir> --db-url postgresql://user:pass@host:5432/dbname --evidence-root <dir>
#
# Refuses to touch a database that already has OGAR tables, and never deletes anything: restoring
# over a live instance is not something a script should do for you. After the restore, point the
# instance's config at the database and evidence directory and run `ogar db upgrade` (a backup
# from an older version is migrated forward).
#
# pg_restore / psql must match the server's major version; for a containerised server:
#   PG_RESTORE="docker exec -i ogar-postgres-1 pg_restore" PSQL="docker exec -i ogar-postgres-1 psql" scripts/restore.sh ...
set -euo pipefail

backup="${1:?usage: scripts/restore.sh <backup-dir> --db-url URL --evidence-root DIR}"
shift
db_url="" evidence_root=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --db-url) db_url="${2:?}"; shift 2 ;;
    --evidence-root) evidence_root="${2:?}"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[[ -n "$db_url" && -n "$evidence_root" ]] || { echo "--db-url and --evidence-root are required" >&2; exit 2; }
[[ -f "$backup/db.dump" && -f "$backup/evidence.tar" && -f "$backup/MANIFEST" ]] || { echo "$backup is not an OGAR backup" >&2; exit 1; }
read -r -a pg_restore <<<"${PG_RESTORE:-pg_restore}"
read -r -a psql <<<"${PSQL:-psql}"

sha() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
for f in db.dump evidence.tar; do
  want="$(sed -n "s/^$f sha256: //p" "$backup/MANIFEST")"
  [[ "$(sha "$backup/$f")" == "$want" ]] || { echo "$f does not match the checksum in MANIFEST" >&2; exit 1; }
done

existing="$("${psql[@]}" "$db_url" -At -c "select count(*) from information_schema.tables where table_schema='public'")"
[[ "$existing" == "0" ]] || { echo "the target database is not empty ($existing tables); restore only into an empty database" >&2; exit 1; }
if [[ -d "$evidence_root" && -n "$(ls -A "$evidence_root" 2>/dev/null)" ]]; then
  echo "the evidence directory $evidence_root is not empty; restore only into an empty directory" >&2; exit 1
fi

"${pg_restore[@]}" --no-owner --no-privileges --exit-on-error -d "$db_url" <"$backup/db.dump"
mkdir -p "$evidence_root"
tar -xf "$backup/evidence.tar" -C "$evidence_root"
echo "restored. Row counts now (compare with MANIFEST):"
for t in operation mission graph_node query_ledger evidence_object audit_log agent_step action_request asset_fact finding_review; do
  echo "rows $t: $("${psql[@]}" "$db_url" -At -c "select count(*) from $t")"
done
