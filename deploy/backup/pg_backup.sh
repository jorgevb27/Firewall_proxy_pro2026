#!/usr/bin/env bash
# Daily PostgreSQL dump with retention (docs/ARCHITECTURE.md §10). Installed by install.sh as
# /usr/local/sbin/fwpro-backup and run by fwpro-backup.timer. By hand: systemctl start fwpro-backup
set -euo pipefail
umask 077

COMPOSE_DIR=${1:?compose directory}
DEST=${2:-/var/backups/fwpro}
KEEP_DAYS=${3:-30}

install -d -m 0700 "$DEST"
stamp=$(date -u +%Y%m%dT%H%M%SZ)
out="$DEST/fwpro-$stamp.sql.gz"
trap 'rm -f "$out.tmp"' EXIT

docker compose --project-directory "$COMPOSE_DIR" exec -T postgres pg_dump -U fwpro --clean --if-exists fwpro </dev/null \
  | gzip -9 > "$out.tmp"
# A dump cut short must not count as a backup (nor let old ones expire).
gzip -dc "$out.tmp" | tail -n 5 | grep -q 'PostgreSQL database dump complete' || { echo "incomplete dump" >&2; exit 1; }
mv "$out.tmp" "$out"

find "$DEST" -name 'fwpro-*.sql.gz' -mtime "+$KEEP_DAYS" -delete
echo "backup written: $out"
