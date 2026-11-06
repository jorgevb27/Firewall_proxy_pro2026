#!/usr/bin/env bash
# Daily PostgreSQL dump with retention (docs/ARCHITECTURE.md §10).
# Example cron: 15 3 * * * root /opt/fwpro/deploy/backup/pg_backup.sh /srv/fwpro-src /var/backups/fwpro 30
set -euo pipefail

COMPOSE_DIR=${1:?compose directory}
DEST=${2:-/var/backups/fwpro}
KEEP_DAYS=${3:-30}

install -d -m 0700 "$DEST"
stamp=$(date -u +%Y%m%dT%H%M%SZ)
out="$DEST/fwpro-$stamp.sql.gz"

docker compose --project-directory "$COMPOSE_DIR" exec -T postgres pg_dump -U fwpro --clean --if-exists fwpro \
  | gzip -9 > "$out.tmp"
mv "$out.tmp" "$out"
chmod 0600 "$out"

find "$DEST" -name 'fwpro-*.sql.gz' -mtime "+$KEEP_DAYS" -delete
echo "backup written: $out"
