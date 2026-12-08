#!/bin/sh
# Dumps the Compose stack's Postgres database to a dated file and deletes old
# dumps. Run it from cron on the server; see docs/deploy.md ("Backups").
#
#   CRYPTOMAP_DIR          directory holding docker-compose.yml and .env (required)
#   CRYPTOMAP_BACKUP_DIR   where the dumps go (required)
#   CRYPTOMAP_BACKUP_KEEP_DAYS  dumps older than this many days are deleted (required)
#
# The dump holds the connector credentials in encrypted form only; restoring it
# needs the same CRYPTOMAP_SECRET_KEY, which is not in the dump.
set -eu

: "${CRYPTOMAP_DIR:?set CRYPTOMAP_DIR to the directory with docker-compose.yml}"
: "${CRYPTOMAP_BACKUP_DIR:?set CRYPTOMAP_BACKUP_DIR to the directory for the dumps}"
: "${CRYPTOMAP_BACKUP_KEEP_DAYS:?set CRYPTOMAP_BACKUP_KEEP_DAYS to the number of days to keep dumps}"
case "$CRYPTOMAP_BACKUP_KEEP_DAYS" in
'' | *[!0-9]*) echo "CRYPTOMAP_BACKUP_KEEP_DAYS must be a whole number of days" >&2; exit 1 ;;
esac

umask 077
mkdir -p "$CRYPTOMAP_BACKUP_DIR"
out="$CRYPTOMAP_BACKUP_DIR/cryptomap-$(date -u +%Y%m%dT%H%M%SZ).dump"

cd "$CRYPTOMAP_DIR"
# Written under a temporary name first: a dump that failed half-way must not
# look like a backup.
if ! docker compose exec -T postgres pg_dump -U cryptomap -d cryptomap --format=custom >"$out.part"; then
	rm -f "$out.part"
	echo "pg_dump failed; no backup written" >&2
	exit 1
fi
if [ ! -s "$out.part" ]; then
	rm -f "$out.part"
	echo "pg_dump wrote nothing; no backup written" >&2
	exit 1
fi
mv "$out.part" "$out"

find "$CRYPTOMAP_BACKUP_DIR" -name 'cryptomap-*.dump' -type f -mtime "+$CRYPTOMAP_BACKUP_KEEP_DAYS" -delete
echo "$out"
