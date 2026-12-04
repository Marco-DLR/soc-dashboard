#!/bin/bash
set -euo pipefail
umask 077

# Credentials are accepted as URL-safe generated secrets. A private temporary
# client config avoids placing the bootstrap password in process arguments.
for name in CLICKHOUSE_USER CLICKHOUSE_PASSWORD CLICKHOUSE_DB \
            SENTINEL_CLICKHOUSE_USER SENTINEL_CLICKHOUSE_PASSWORD \
            SENTINEL_CLICKHOUSE_MIGRATOR_USER SENTINEL_CLICKHOUSE_MIGRATOR_PASSWORD; do
  if [[ -z "${!name:-}" ]]; then echo "Missing required ClickHouse initialization setting: $name" >&2; exit 1; fi
done
for name in CLICKHOUSE_USER SENTINEL_CLICKHOUSE_USER SENTINEL_CLICKHOUSE_MIGRATOR_USER CLICKHOUSE_DB; do
  if [[ ! "${!name}" =~ ^[A-Za-z][A-Za-z0-9_]{0,62}$ ]]; then echo "Invalid ClickHouse identifier in $name" >&2; exit 1; fi
done
for name in CLICKHOUSE_USER SENTINEL_CLICKHOUSE_USER SENTINEL_CLICKHOUSE_MIGRATOR_USER; do
  if [[ "${!name,,}" == "default" ]]; then echo "ClickHouse identities may not use the default account" >&2; exit 1; fi
done
for name in CLICKHOUSE_PASSWORD SENTINEL_CLICKHOUSE_PASSWORD SENTINEL_CLICKHOUSE_MIGRATOR_PASSWORD; do
  if [[ ! "${!name}" =~ ^[A-Za-z0-9_-]{32,128}$ || "${!name^^}" == REPLACE_* ]]; then
    echo "Use a 32-128 character URL-safe generated secret for $name" >&2; exit 1
  fi
done
if [[ "$SENTINEL_CLICKHOUSE_USER" == "$SENTINEL_CLICKHOUSE_MIGRATOR_USER" || \
      "$SENTINEL_CLICKHOUSE_USER" == "$CLICKHOUSE_USER" || \
      "$SENTINEL_CLICKHOUSE_MIGRATOR_USER" == "$CLICKHOUSE_USER" ]]; then
  echo "Bootstrap, runtime, and migrator ClickHouse users must be distinct" >&2; exit 1
fi
if [[ "$CLICKHOUSE_PASSWORD" == "$SENTINEL_CLICKHOUSE_PASSWORD" || \
      "$CLICKHOUSE_PASSWORD" == "$SENTINEL_CLICKHOUSE_MIGRATOR_PASSWORD" || \
      "$SENTINEL_CLICKHOUSE_PASSWORD" == "$SENTINEL_CLICKHOUSE_MIGRATOR_PASSWORD" ]]; then
  echo "Bootstrap, runtime, and migrator ClickHouse secrets must be distinct" >&2; exit 1
fi

config="$(mktemp)"
queries="$(mktemp)"
trap 'rm -f "$config" "$queries"' EXIT
cat >"$config" <<EOF
<config>
  <user>${CLICKHOUSE_USER}</user>
  <password>${CLICKHOUSE_PASSWORD}</password>
  <host>127.0.0.1</host>
  <port>9000</port>
  <settings><log_queries>0</log_queries></settings>
</config>
EOF

runtime_hash="$(printf %s "$SENTINEL_CLICKHOUSE_PASSWORD" | sha256sum | cut -d ' ' -f 1)"
migrator_hash="$(printf %s "$SENTINEL_CLICKHOUSE_MIGRATOR_PASSWORD" | sha256sum | cut -d ' ' -f 1)"
runtime="\`$SENTINEL_CLICKHOUSE_USER\`"
migrator="\`$SENTINEL_CLICKHOUSE_MIGRATOR_USER\`"
database="\`$CLICKHOUSE_DB\`"

cat >"$queries" <<EOF
CREATE USER IF NOT EXISTS $runtime IDENTIFIED WITH sha256_hash BY '$runtime_hash';
ALTER USER $runtime IDENTIFIED WITH sha256_hash BY '$runtime_hash' DEFAULT ROLE NONE;
CREATE USER IF NOT EXISTS $migrator IDENTIFIED WITH sha256_hash BY '$migrator_hash';
ALTER USER $migrator IDENTIFIED WITH sha256_hash BY '$migrator_hash' DEFAULT ROLE NONE;
GRANT SELECT, INSERT ON $database.security_events TO $runtime;
GRANT CREATE TABLE, ALTER TABLE ON $database.* TO $migrator;
EOF
clickhouse-client --config-file "$config" --multiquery --queries-file "$queries"
