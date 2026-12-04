import sys
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


class PrivilegeSeparationConfigTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
        cls.integration = yaml.safe_load((ROOT / "docker-compose.integration.yml").read_text(encoding="utf-8"))

    def test_api_receives_runtime_only_not_bootstrap_or_migrator_secrets(self):
        api = self.compose["services"]["api"]["environment"]
        for forbidden in ("POSTGRES_USER", "POSTGRES_PASSWORD", "CLICKHOUSE_USER", "CLICKHOUSE_PASSWORD",
                          "SENTINEL_MIGRATOR_USER", "SENTINEL_MIGRATOR_PASSWORD",
                          "SENTINEL_CLICKHOUSE_MIGRATOR_USER", "SENTINEL_CLICKHOUSE_MIGRATOR_PASSWORD",
                          "SENTINEL_MIGRATION_MODE"):
            self.assertNotIn(forbidden, api)
        self.assertIn("SENTINEL_DB_USER", api)
        self.assertIn("SENTINEL_DB_PASSWORD", api)
        self.assertIn("SENTINEL_CLICKHOUSE_USER", api)
        self.assertIn("SENTINEL_CLICKHOUSE_PASSWORD", api)

    def test_postgres_initializer_is_idempotent_and_quotes_dynamic_identifiers_and_passwords(self):
        script = (ROOT / "infra/postgres/init/010_sentinel_roles.sql").read_text(encoding="utf-8")
        self.assertIn("CREATE ROLE %I", script)
        self.assertIn("PASSWORD %L", script)
        self.assertIn("WHERE NOT EXISTS", script)
        self.assertIn("NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION", script)
        self.assertIn("GRANT CONNECT ON DATABASE", script)
        grants = (ROOT / "infra/postgres/ops/grant_runtime.sql").read_text(encoding="utf-8")
        self.assertIn("GRANT SELECT, INSERT, UPDATE", grants)
        self.assertIn("tablename <> 'alembic_version'", grants)
        self.assertIn("tablename = 'alembic_version'", grants)
        self.assertIn("duplicate_identity", script)

    def test_migrator_is_manual_profile_and_has_no_superuser_grants(self):
        migrator = self.compose["services"]["migrator"]
        self.assertEqual(migrator["profiles"], ["migrations"])
        self.assertEqual(migrator["command"], ["alembic", "upgrade", "head"])
        script = (ROOT / "infra/postgres/init/010_sentinel_roles.sql").read_text(encoding="utf-8")
        self.assertIn("USAGE, CREATE ON SCHEMA public", script)
        self.assertIn("NOCREATEDB NOCREATEROLE", script)
        self.assertNotIn("SUPERUSER", script.replace("NOSUPERUSER", ""))

    def test_clickhouse_initializer_uses_config_file_and_least_privilege_grants(self):
        script = (ROOT / "infra/clickhouse/init/002_sentinel_users.sh").read_text(encoding="utf-8")
        self.assertIn("umask 077", script)
        self.assertIn("mktemp", script)
        self.assertIn("--config-file", script)
        self.assertIn("--queries-file", script)
        self.assertNotIn("--query ", script)
        self.assertNotIn("--password ", script)
        self.assertIn("sha256_hash", script)
        self.assertIn('ClickHouse identities may not use the default account', script)
        self.assertIn("GRANT SELECT, INSERT ON", script)
        self.assertIn("GRANT CREATE TABLE, ALTER TABLE ON", script)
        self.assertNotIn("GRANT ALL", script.upper())

    def test_clickhouse_liveness_is_ping_and_api_readiness_is_authenticated(self):
        for compose in (self.compose, self.integration):
            service = compose["services"]["clickhouse" if "clickhouse" in compose["services"] else "clickhouse-test"]
            check = " ".join(service["healthcheck"]["test"])
            self.assertIn("/ping", check)
            self.assertNotIn("clickhouse-client", check)
            self.assertNotIn("PASSWORD", check.upper())
        api_check = self.compose["services"]["api"]["healthcheck"]["test"][-1]
        self.assertIn("/health/ready", api_check)
        api_source = (ROOT / "apps/api/app/main.py").read_text(encoding="utf-8")
        self.assertIn('query("SELECT 1 FROM security_events LIMIT 0"', api_source)

    def test_integration_compose_uses_isolated_distinct_identities(self):
        pg = self.integration["services"]["postgres-test"]["environment"]
        ch = self.integration["services"]["clickhouse-test"]["environment"]
        self.assertNotEqual(pg["POSTGRES_USER"], pg["SENTINEL_DB_USER"])
        self.assertNotEqual(pg["SENTINEL_DB_USER"], pg["SENTINEL_MIGRATOR_USER"])
        self.assertNotEqual(ch["CLICKHOUSE_USER"], ch["SENTINEL_CLICKHOUSE_USER"])
        self.assertNotEqual(ch["SENTINEL_CLICKHOUSE_USER"], ch["SENTINEL_CLICKHOUSE_MIGRATOR_USER"])


if __name__ == "__main__":
    unittest.main()
