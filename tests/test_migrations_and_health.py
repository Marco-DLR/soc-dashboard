import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect


API_ROOT = Path(__file__).resolve().parents[1] / "apps" / "api"
sys.path.insert(0, str(API_ROOT))

from app import main as api_main  # noqa: E402
from app import cli as api_cli  # noqa: E402
from app import clickhouse as api_clickhouse  # noqa: E402
from app.config import settings  # noqa: E402


class MigrationTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.database_path = Path(self.tempdir.name) / "migration-test.sqlite"
        self.config = Config(str(API_ROOT / "alembic.ini"))
        self.config.attributes["database_url"] = f"sqlite:///{self.database_path.as_posix()}"

    def tearDown(self):
        self.tempdir.cleanup()

    def test_initial_migration_creates_model_schema_and_is_current(self):
        command.upgrade(self.config, "head")
        engine = create_engine(f"sqlite:///{self.database_path.as_posix()}")
        try:
            inspector = inspect(engine)
            self.assertTrue({"servers", "agents", "agent_status", "wazuh_sync_state", "wazuh_sync_runs",
                             "users", "user_sessions", "auth_audit_events", "login_attempts",
                             "alembic_version"}.issubset(
                set(inspector.get_table_names())
            ))
            with engine.connect() as connection:
                revision = MigrationContext.configure(connection).get_current_revision()
            self.assertEqual(revision, "20261203_0005")
            output = StringIO()
            with patch.object(api_cli, "engine", engine), \
                 patch("sys.argv", ["app.cli", "db-version"]), \
                 redirect_stdout(output):
                api_cli.main()
            self.assertEqual(output.getvalue().strip(), "20261203_0005")
        finally:
            engine.dispose()

        command.check(self.config)

    def test_initial_migration_has_no_destructive_downgrade(self):
        command.upgrade(self.config, "head")
        with self.assertRaisesRegex(RuntimeError, "forward-only"):
            command.downgrade(self.config, "base")
        engine = create_engine(f"sqlite:///{self.database_path.as_posix()}")
        try:
            self.assertIn("servers", inspect(engine).get_table_names())
        finally:
            engine.dispose()

    def test_database_version_command_hides_connection_errors(self):
        output = StringIO()
        with patch.object(api_cli, "engine") as engine, \
             patch("sys.argv", ["app.cli", "db-version"]), \
             redirect_stdout(output):
            engine.connect.side_effect = RuntimeError("password=private-value")
            with self.assertRaisesRegex(SystemExit, "check database availability") as caught:
                api_cli.main()
        self.assertIsNone(caught.exception.__cause__)
        self.assertNotIn("private-value", str(caught.exception))


class HealthAndStartupTests(unittest.TestCase):
    def setUp(self):
        self.old_environment = settings.app_env
        self.old_auto_create = settings.auto_create_schema
        settings.app_env = "production"
        settings.auto_create_schema = False
        self.client = TestClient(api_main.app)

    def tearDown(self):
        self.client.close()
        settings.app_env = self.old_environment
        settings.auto_create_schema = self.old_auto_create

    def test_liveness_does_not_require_database_dependencies(self):
        with patch.object(api_main, "check_postgres", side_effect=AssertionError), \
             patch.object(api_main, "check_clickhouse", side_effect=AssertionError):
            response = self.client.get("/health/live")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "alive")

    def test_readiness_reports_dependency_failure_without_internal_details(self):
        with patch.object(api_main, "check_postgres", return_value="unavailable"), \
             patch.object(api_main, "check_clickhouse", return_value="ok"):
            response = self.client.get("/health/ready")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json(), {
            "status": "not_ready",
            "dependencies": {"postgres": "unavailable", "clickhouse": "ok"},
        })
        self.assertNotIn("password", response.text.lower())

    def test_readiness_succeeds_when_dependencies_are_available(self):
        with patch.object(api_main, "check_postgres", return_value="ok"), \
             patch.object(api_main, "check_clickhouse", return_value="ok"):
            response = self.client.get("/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "ready")

    def test_postgres_probe_uses_bounded_connection_and_schema_query(self):
        probe_engine = MagicMock()
        connection = probe_engine.connect.return_value.__enter__.return_value
        with patch.object(api_main, "create_engine", return_value=probe_engine) as create_probe:
            self.assertEqual(api_main.check_postgres(), "ok")
        self.assertEqual(create_probe.call_args.kwargs["poolclass"].__name__, "NullPool")
        self.assertEqual(create_probe.call_args.kwargs["connect_args"]["connect_timeout"],
                         settings.healthcheck_timeout_seconds)
        connection.execute.assert_called_once()
        self.assertIn("FROM servers", str(connection.execute.call_args.args[0]))
        probe_engine.dispose.assert_called_once_with()

    def test_clickhouse_probe_closes_client_and_hides_connection_error(self):
        client = Mock()
        client.query.side_effect = RuntimeError("sensitive connection details")
        with patch.object(api_main.clickhouse_connect, "get_client", return_value=client) as get_client:
            self.assertEqual(api_main.check_clickhouse(), "unavailable")
        self.assertEqual(get_client.call_args.kwargs["connect_timeout"],
                         settings.healthcheck_timeout_seconds)
        self.assertEqual(get_client.call_args.kwargs["query_retries"], 0)
        client.close.assert_called_once_with()

    def test_clickhouse_event_insert_closes_client(self):
        client = Mock()
        with patch.object(api_clickhouse.clickhouse_connect, "get_client", return_value=client):
            count = api_clickhouse.insert_events("agent", 7, [{
                "event_id": "integration-event-1",
                "source": "test",
                "event_type": "probe",
                "severity": "info",
                "event_time": "2026-12-02T00:00:00Z",
                "payload": {},
            }])
        self.assertEqual(count, 1)
        client.insert.assert_called_once()
        client.close.assert_called_once_with()

    def test_clickhouse_wazuh_insert_writes_explicit_expanded_columns(self):
        client = Mock()
        row = {
            "event_id": "hash", "agent_id": "", "server_id": 0,
            "source": "wazuh_indexer", "event_type": "alert", "severity": "",
            "event_time": "2026-12-02T00:00:00Z", "ingested_at": "2026-12-02T00:00:01Z",
            "payload": "{}", "wazuh_index": "index", "wazuh_document_id": "doc",
            "agent_name": None, "rule_id": None, "rule_description": None,
            "source_ip": None, "destination_ip": None, "user_name": None,
            "category": [], "raw_event": "{}",
            "wazuh_ingestion_time": None,
        }
        with patch.object(api_clickhouse.clickhouse_connect, "get_client", return_value=client):
            self.assertEqual(api_clickhouse.insert_wazuh_alerts([row]), 1)
        _, values = client.insert.call_args.args
        self.assertEqual(values[0][0], "hash")
        self.assertIn("wazuh_document_id", client.insert.call_args.kwargs["column_names"])
        client.close.assert_called_once_with()

    def test_create_all_is_available_only_for_explicit_development_mode(self):
        settings.app_env = "development"
        settings.auto_create_schema = True
        with patch.object(api_main.Base.metadata, "create_all") as create_all:
            api_main.startup()
        create_all.assert_called_once_with(bind=api_main.engine)

        settings.app_env = "production"
        with self.assertRaisesRegex(RuntimeError, "only when APP_ENV=development"):
            api_main.startup()


if __name__ == "__main__":
    unittest.main()
