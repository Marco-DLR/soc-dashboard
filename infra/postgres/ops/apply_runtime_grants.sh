#!/bin/sh
set -eu
: "${POSTGRES_USER:?Bootstrap role is required}"
: "${POSTGRES_PASSWORD:?Bootstrap secret is required}"
: "${POSTGRES_DB:?Database name is required}"
: "${SENTINEL_DB_USER:?Runtime role is required}"
export PGPASSWORD="$POSTGRES_PASSWORD"
exec psql -h 127.0.0.1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
  -v ON_ERROR_STOP=1 -f /opt/sentinel-postgres-ops/grant_runtime.sql
