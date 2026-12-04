import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from pydantic import ValidationError
from sqlalchemy.engine import make_url

API_ROOT = Path(__file__).resolve().parents[1] / "apps" / "api"
sys.path.insert(0, str(API_ROOT))
from app.config import Settings  # noqa: E402


def production_values():
    return {
        "app_env": "production",
        "sentinel_db_user": "sentinel_runtime",
        "sentinel_db_password": "Pg-runtime-secret-93/@:safe".ljust(32, "Q"),
        "sentinel_db_name": "sentinel_test",
        "postgres_host": "postgres",
        "postgres_port": 5432,
        "sentinel_clickhouse_user": "sentinel_runtime",
        "sentinel_clickhouse_password": "Ch-runtime-secret-27".ljust(32, "z"),
    }


class ProductionCredentialConfigurationTests(unittest.TestCase):
    def test_production_url_uses_only_runtime_identity(self):
        configured = Settings(_env_file=None, **production_values())
        parsed = make_url(configured.database_url)
        self.assertEqual(parsed.username, "sentinel_runtime")
        self.assertEqual(parsed.password, "Pg-runtime-secret-93/@:safe".ljust(32, "Q"))
        self.assertEqual(parsed.database, "sentinel_test")
        self.assertEqual(parsed.host, "postgres")

    def test_missing_runtime_database_variables_fail_closed(self):
        for name in ("sentinel_db_user", "sentinel_db_password", "sentinel_db_name"):
            with self.subTest(name=name), self.assertRaises(ValidationError):
                Settings(_env_file=None, **{**production_values(), name: None})

    def test_empty_and_placeholder_runtime_credentials_are_rejected(self):
        for name in ("sentinel_db_user", "sentinel_db_password", "sentinel_db_name",
                     "sentinel_clickhouse_user", "sentinel_clickhouse_password"):
            for value in ("", "   "):
                with self.subTest(name=name, value=repr(value)), self.assertRaises(ValidationError):
                    Settings(_env_file=None, **{**production_values(), name: value})
        for name in ("sentinel_db_password", "sentinel_clickhouse_password"):
            for value in ("sentinel", "postgres", "password", "REPLACE_WITH_SECRET"):
                with self.subTest(name=name, value=value), self.assertRaises(ValidationError):
                    Settings(_env_file=None, **{**production_values(), name: value})

    def test_bootstrap_and_runtime_clickhouse_users_cannot_be_same_if_declared(self):
        with self.assertRaisesRegex(ValidationError, "distinct"):
            Settings(_env_file=None, **{**production_values(), "clickhouse_user": "sentinel_runtime"})

    def test_secrets_are_hidden_from_settings_repr_and_errors(self):
        values = production_values()
        configured = Settings(_env_file=None, **values)
        self.assertNotIn(values["sentinel_db_password"], repr(configured))
        self.assertNotIn(values["sentinel_clickhouse_password"], repr(configured))
        with self.assertRaises(ValidationError) as caught:
            Settings(_env_file=None, **{**values, "sentinel_db_password": "REPLACE_exposed-value"})
        self.assertNotIn("exposed-value", str(caught.exception))

    def test_supplied_database_url_must_match_runtime_credentials(self):
        values = production_values()
        values["database_url"] = "postgresql+psycopg://other:wrong@postgres:5432/elsewhere"
        with self.assertRaisesRegex(ValidationError, "DATABASE_URL must match") as caught:
            Settings(_env_file=None, **values)
        self.assertNotIn("wrong", str(caught.exception))

    def test_migration_mode_uses_only_limited_migrator_credentials(self):
        configured = Settings(_env_file=None, app_env="production", sentinel_migration_mode=True,
                              sentinel_migrator_user="sentinel_migrator",
                              sentinel_migrator_password="Pg-migrator-secret-abc".ljust(32, "X"),
                              sentinel_db_name="sentinel_test", postgres_host="postgres")
        parsed = make_url(configured.database_url)
        self.assertEqual(parsed.username, "sentinel_migrator")
        self.assertEqual(parsed.password, "Pg-migrator-secret-abc".ljust(32, "X"))

    def test_fastapi_refuses_to_start_with_migrator_identity(self):
        env = os.environ.copy()
        for key in ("SENTINEL_DB_USER", "SENTINEL_DB_PASSWORD", "SENTINEL_DB_NAME",
                    "SENTINEL_CLICKHOUSE_USER", "SENTINEL_CLICKHOUSE_PASSWORD"):
            env.pop(key, None)
        env.update({"APP_ENV": "production", "SENTINEL_MIGRATION_MODE": "true",
                    "SENTINEL_MIGRATOR_USER": "sentinel_migrator",
                    "SENTINEL_MIGRATOR_PASSWORD": "Migrate-test-secret".ljust(32, "X"),
                    "SENTINEL_DB_NAME": "sentinel_test", "POSTGRES_HOST": "postgres"})
        result = subprocess.run([sys.executable, "-c", "from app.main import app"], cwd=API_ROOT,
                                env=env, capture_output=True, text=True, timeout=15)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("FastAPI cannot start with the migrator identity", result.stderr)
        self.assertNotIn("Migrate-test-secret", result.stderr)

    def test_development_and_testing_remain_usable_without_production_secrets(self):
        for app_env in ("development", "test"):
            with self.subTest(app_env=app_env):
                configured = Settings(_env_file=None, app_env=app_env)
                self.assertEqual(configured.app_env, app_env)
                self.assertEqual(configured.database_url,
                                 "sqlite://" if app_env == "test" else "sqlite:///./sentinel-local.db")

    def test_default_environment_requires_runtime_secrets(self):
        with patch.dict(os.environ, {}, clear=True), self.assertRaises(ValidationError):
            Settings(_env_file=None)

    def test_importing_production_settings_fails_without_runtime_credentials(self):
        env = os.environ.copy()
        for key in ("SENTINEL_DB_USER", "SENTINEL_DB_PASSWORD", "SENTINEL_DB_NAME",
                    "SENTINEL_CLICKHOUSE_USER", "SENTINEL_CLICKHOUSE_PASSWORD",
                    "POSTGRES_USER", "POSTGRES_PASSWORD", "POSTGRES_DB", "DATABASE_URL"):
            env.pop(key, None)
        env["APP_ENV"] = "production"
        env["PGPASSWORD"] = "never-print-this-value"
        result = subprocess.run([sys.executable, "-c", "from app.main import app"], cwd=API_ROOT,
                                env=env, capture_output=True, text=True, timeout=15)
        self.assertNotEqual(result.returncode, 0)
        combined = result.stdout + result.stderr
        self.assertIn("SENTINEL_DB_USER", combined)
        self.assertNotIn("never-print-this-value", combined)

    def test_bootstrap_credentials_are_never_a_runtime_fallback(self):
        env = os.environ.copy()
        for key in ("SENTINEL_DB_USER", "SENTINEL_DB_PASSWORD", "SENTINEL_DB_NAME",
                    "SENTINEL_CLICKHOUSE_USER", "SENTINEL_CLICKHOUSE_PASSWORD"):
            env.pop(key, None)
        env.update({"APP_ENV": "production", "POSTGRES_USER": "bootstrap",
                    "POSTGRES_PASSWORD": "Pg-bootstrap-secret-abc", "POSTGRES_DB": "sentinel",
                    "CLICKHOUSE_USER": "bootstrap", "CLICKHOUSE_PASSWORD": "Ch-bootstrap-secret-abc"})
        result = subprocess.run([sys.executable, "-c", "from app.main import app"], cwd=API_ROOT,
                                env=env, capture_output=True, text=True, timeout=15)
        self.assertNotEqual(result.returncode, 0)
        combined = result.stdout + result.stderr
        self.assertIn("SENTINEL_DB_USER", combined)
        self.assertNotIn("Pg-bootstrap-secret-abc", combined)
        self.assertNotIn("Ch-bootstrap-secret-abc", combined)


if __name__ == "__main__":
    unittest.main()
