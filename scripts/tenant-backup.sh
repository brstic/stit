#!/bin/sh
# Backup of one organisation, and its restore into an installation of its own.
#
#   scripts/tenant-backup.sh dump ORGANISATION FILE
#   scripts/tenant-backup.sh restore ORGANISATION FILE
#
# STIT_DATABASE_URL names the database; keep the password in ~/.pgpass, not in
# the URL, where other users of the machine could see it. PG_BINDIR may name
# the directory of pg_dump and psql.
#
# The dump is made as the role stit_app under row security: the database itself
# leaves out every other organisation, not a filter written here. Counters of
# budgets and used proofs are not part of it, as they are of no organisation's
# table; after a restore everything issued before must be voided anyway
# (docs/recovery.md).
set -eu
umask 077
usage() { sed -n '4,5p' "$0" | cut -c3- >&2; exit 2; }
[ $# = 3 ] || usage
: "${STIT_DATABASE_URL:?the database to dump or restore}"
bin=${PG_BINDIR:+$PG_BINDIR/}
case $2 in *[!a-z0-9-]* | '' | -*) echo "not the name of an organisation: $2" >&2; exit 2 ;; esac
export PGOPTIONS="-c stit.tenant=$2"

case $1 in
dump)
  "${bin}pg_dump" --dbname="$STIT_DATABASE_URL" --role=stit_app --enable-row-security \
    --data-only --rows-per-insert=200 --no-owner \
    --exclude-table=schema_migrations --exclude-table=budget_windows --exclude-table=replay_uses \
    --file="$3.part"
  # An organisation that does not exist would be an empty backup.
  if ! grep -q '^INSERT INTO public.tenants ' "$3.part"; then
    rm -f "$3.part"
    echo "the database has no organisation $2" >&2
    exit 1
  fi
  mv "$3.part" "$3"
  ;;
restore)
  # Only into an empty, migrated database: rows of two histories do not mix.
  n=$("${bin}psql" --dbname="$STIT_DATABASE_URL" --no-psqlrc -XAtc 'SELECT count(*) FROM tenants')
  if [ "$n" != 0 ]; then
    echo "the database already holds an organisation" >&2
    exit 1
  fi
  "${bin}psql" --dbname="$STIT_DATABASE_URL" -X --quiet --single-transaction -v ON_ERROR_STOP=1 --file="$3" >/dev/null
  ;;
*) usage ;;
esac
