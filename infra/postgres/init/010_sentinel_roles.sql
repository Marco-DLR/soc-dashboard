-- Runs only on first initialization of an empty PGDATA by the official image.
-- \getenv + format(%I/%L) safely quote role names and passwords. It is not a
-- reconciliation mechanism for already initialized databases.
\getenv sentinel_runtime_user SENTINEL_DB_USER
\getenv sentinel_runtime_password SENTINEL_DB_PASSWORD
\getenv sentinel_migrator_user SENTINEL_MIGRATOR_USER
\getenv sentinel_migrator_password SENTINEL_MIGRATOR_PASSWORD
\getenv sentinel_bootstrap_user POSTGRES_USER
\getenv sentinel_bootstrap_password POSTGRES_PASSWORD

SELECT CASE WHEN (:'sentinel_runtime_user' IN (:'sentinel_migrator_user', :'sentinel_bootstrap_user')
        OR :'sentinel_migrator_user' = :'sentinel_bootstrap_user') THEN 'true' ELSE 'false' END
        AS duplicate_identity \gset
\if :duplicate_identity
  \echo 'Bootstrap, runtime, and migrator PostgreSQL roles must be distinct.'
  \quit 3
\endif
SELECT CASE WHEN (:'sentinel_runtime_password' IN (:'sentinel_migrator_password', :'sentinel_bootstrap_password')
        OR :'sentinel_migrator_password' = :'sentinel_bootstrap_password'
        OR length(:'sentinel_runtime_password') < 32
        OR length(:'sentinel_migrator_password') < 32
        OR length(:'sentinel_bootstrap_password') < 32
        OR left(upper(:'sentinel_runtime_password'), 8) = 'REPLACE_'
        OR left(upper(:'sentinel_migrator_password'), 8) = 'REPLACE_'
        OR left(upper(:'sentinel_bootstrap_password'), 8) = 'REPLACE_') THEN 'true' ELSE 'false' END
        AS invalid_secret \gset
\if :invalid_secret
  \echo 'Bootstrap, runtime, and migrator PostgreSQL secrets must be distinct non-placeholder values.'
  \quit 3
\endif

\o /dev/null
SELECT format('CREATE ROLE %I LOGIN', :'sentinel_runtime_user')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'sentinel_runtime_user') \gexec
SELECT format('ALTER ROLE %I WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION',
              :'sentinel_runtime_user', :'sentinel_runtime_password') \gexec

SELECT format('CREATE ROLE %I LOGIN', :'sentinel_migrator_user')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'sentinel_migrator_user') \gexec
SELECT format('ALTER ROLE %I WITH LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION',
              :'sentinel_migrator_user', :'sentinel_migrator_password') \gexec

SELECT format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), :'sentinel_runtime_user') \gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), :'sentinel_migrator_user') \gexec
SELECT format('GRANT USAGE ON SCHEMA public TO %I', :'sentinel_runtime_user') \gexec
SELECT format('GRANT USAGE, CREATE ON SCHEMA public TO %I', :'sentinel_migrator_user') \gexec
