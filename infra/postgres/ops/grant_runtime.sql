-- Run only after reviewed Alembic migrations, as the PostgreSQL bootstrap user.
-- This explicitly excludes alembic_version so the API cannot fake migration state.
\getenv sentinel_runtime_user SENTINEL_DB_USER
SELECT format('GRANT SELECT, INSERT, UPDATE ON TABLE %I.%I TO %I', schemaname, tablename,
              :'sentinel_runtime_user')
FROM pg_tables
WHERE schemaname = 'public' AND tablename <> 'alembic_version'
\gexec
SELECT format('GRANT SELECT ON TABLE %I.%I TO %I', schemaname, tablename, :'sentinel_runtime_user')
FROM pg_tables
WHERE schemaname = 'public' AND tablename = 'alembic_version'
\gexec
SELECT format('GRANT USAGE, SELECT ON SEQUENCE %I.%I TO %I', sequence_schema, sequence_name,
              :'sentinel_runtime_user')
FROM information_schema.sequences
WHERE sequence_schema = 'public'
\gexec
