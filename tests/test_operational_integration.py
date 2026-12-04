import os
import sys
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from sqlalchemy.engine import make_url

import clickhouse_connect
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy import text
from sqlalchemy.orm import sessionmaker


API_ROOT = Path(__file__).resolve().parents[1] / "apps" / "api"
sys.path.insert(0, str(API_ROOT))

from app import main as api_main  # noqa: E402
from app.auth import generate_token, hash_token  # noqa: E402
from app.clickhouse import insert_wazuh_alerts, settings as ch_settings  # noqa: E402
from app.config import settings as app_settings  # noqa: E402
from app.db import get_db  # noqa: E402
from app.models import Agent, Server  # noqa: E402
from app.integrations.wazuh.indexer.schemas import AlertPage, WazuhAlert  # noqa: E402
from app.integrations.wazuh.sync.service import WazuhSyncService  # noqa: E402


class OperationalIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.environ.get("SENTINEL_RUN_INTEGRATION") != "1":
            raise unittest.SkipTest("Set SENTINEL_RUN_INTEGRATION=1 after starting isolated integration services")

        cls.database_url = os.environ.get("SENTINEL_TEST_DATABASE_URL", "")
        cls.migrator_database_url = os.environ.get("SENTINEL_TEST_MIGRATOR_DATABASE_URL", "")
        cls.bootstrap_database_url = os.environ.get("SENTINEL_TEST_BOOTSTRAP_DATABASE_URL", "")
        cls.clickhouse_host = os.environ.get("SENTINEL_TEST_CLICKHOUSE_HOST", "127.0.0.1")
        cls.clickhouse_port = int(os.environ.get("SENTINEL_TEST_CLICKHOUSE_PORT", "18124"))
        cls.clickhouse_user = os.environ.get("SENTINEL_TEST_CLICKHOUSE_USER", "sentinel_it")
        cls.clickhouse_password = os.environ.get("SENTINEL_TEST_CLICKHOUSE_PASSWORD", "")
        cls.clickhouse_migrator_user = os.environ.get("SENTINEL_TEST_CLICKHOUSE_MIGRATOR_USER", "")
        cls.clickhouse_migrator_password = os.environ.get("SENTINEL_TEST_CLICKHOUSE_MIGRATOR_PASSWORD", "")
        cls.clickhouse_database = os.environ.get("SENTINEL_TEST_CLICKHOUSE_DATABASE", "sentinel_test")

        pg_url = make_url(cls.database_url) if cls.database_url else None
        migration_url = make_url(cls.migrator_database_url) if cls.migrator_database_url else None
        bootstrap_url = make_url(cls.bootstrap_database_url) if cls.bootstrap_database_url else None
        if (pg_url is None or pg_url.database != "sentinel_test"
                or pg_url.host not in {"127.0.0.1", "localhost", "::1"}):
            raise RuntimeError("Integration tests require a loopback PostgreSQL URL for database sentinel_test")
        if (migration_url is None or migration_url.database != "sentinel_test"
                or migration_url.host not in {"127.0.0.1", "localhost", "::1"}
                or migration_url.username == pg_url.username):
            raise RuntimeError("Integration migrations require a separate loopback migrator identity")
        if (bootstrap_url is None or bootstrap_url.database != "sentinel_test"
                or bootstrap_url.host not in {"127.0.0.1", "localhost", "::1"}
                or bootstrap_url.username in {pg_url.username, migration_url.username}):
            raise RuntimeError("Integration setup requires a separate loopback bootstrap identity")
        if pg_url.username == migration_url.username:
            raise RuntimeError("PostgreSQL runtime and migrator identities must be different")
        if (cls.clickhouse_host not in {"127.0.0.1", "localhost", "::1"}
                or cls.clickhouse_database != "sentinel_test"
                or not cls.clickhouse_password or not cls.clickhouse_migrator_user
                or not cls.clickhouse_migrator_password):
            raise RuntimeError("Integration tests require loopback ClickHouse and database sentinel_test")

        cls.engine = create_engine(cls.database_url, pool_pre_ping=True, connect_args={"connect_timeout": 3})
        cls.sessions = sessionmaker(bind=cls.engine, autoflush=False, autocommit=False)
        alembic_config = Config(str(API_ROOT / "alembic.ini"))
        alembic_config.attributes["database_url"] = cls.migrator_database_url
        command.upgrade(alembic_config, "head")
        command.check(alembic_config)

        bootstrap_engine = create_engine(cls.bootstrap_database_url, connect_args={"connect_timeout": 3})
        try:
            with bootstrap_engine.begin() as connection:
                quote = connection.dialect.identifier_preparer.quote
                runtime_role = quote(pg_url.username)
                connection.execute(text(f"GRANT CONNECT ON DATABASE {quote(pg_url.database)} TO {runtime_role}"))
                connection.execute(text(f"GRANT USAGE ON SCHEMA public TO {runtime_role}"))
                tables = connection.execute(text("SELECT tablename FROM pg_tables WHERE schemaname='public' AND tablename <> 'alembic_version'")).scalars()
                for table in tables:
                    connection.execute(text(f"GRANT SELECT, INSERT, UPDATE ON TABLE public.{quote(table)} TO {runtime_role}"))
                sequences = connection.execute(text("SELECT sequence_name FROM information_schema.sequences WHERE sequence_schema='public'")).scalars()
                for sequence in sequences:
                    connection.execute(text(f"GRANT USAGE, SELECT ON SEQUENCE public.{quote(sequence)} TO {runtime_role}"))
        finally:
            bootstrap_engine.dispose()

        cls.old_app_database_url = app_settings.database_url
        app_settings.database_url = cls.database_url
        cls.old_clickhouse_settings = (
            ch_settings.clickhouse_host, ch_settings.clickhouse_port,
            ch_settings.sentinel_clickhouse_user, ch_settings.sentinel_clickhouse_password,
            ch_settings.clickhouse_database,
        )
        ch_settings.clickhouse_host = cls.clickhouse_host
        ch_settings.clickhouse_port = cls.clickhouse_port
        ch_settings.sentinel_clickhouse_user = cls.clickhouse_user
        ch_settings.sentinel_clickhouse_password = cls.clickhouse_password
        ch_settings.clickhouse_database = cls.clickhouse_database

        cls.client = clickhouse_connect.get_client(
            host=cls.clickhouse_host, port=cls.clickhouse_port,
            username=cls.clickhouse_user, password=cls.clickhouse_password,
            database=cls.clickhouse_database, connect_timeout=3, send_receive_timeout=3,
        )
        cls.client.query("SELECT 1 FROM security_events LIMIT 0")
        migration_path = Path(__file__).resolve().parents[1] / "infra" / "clickhouse" / "migrations" / "002_wazuh_event_columns.sql"
        cls.clickhouse_migrator_client = clickhouse_connect.get_client(
            host=cls.clickhouse_host, port=cls.clickhouse_port,
            username=cls.clickhouse_migrator_user, password=cls.clickhouse_migrator_password,
            database=cls.clickhouse_database, connect_timeout=3, send_receive_timeout=3,
        )
        for statement in migration_path.read_text(encoding="utf-8").split(";"):
            if statement.strip():
                cls.clickhouse_migrator_client.command(statement.strip())
        if api_main.check_postgres() != "ok" or api_main.check_clickhouse() != "ok":
            raise RuntimeError("Integration dependencies are not ready for Sentinel schema operations")

        cls.server_name = f"integration-{uuid.uuid4()}"
        cls.agent_id = str(uuid.uuid4())
        cls.token = generate_token()
        with cls.sessions() as session:
            server = Server(name=cls.server_name, hostname="integration-test", environment="test")
            session.add(server)
            session.flush()
            session.add(Agent(public_id=cls.agent_id, server_id=server.id, token_hash=hash_token(cls.token)))
            session.commit()

        def get_test_db():
            session = cls.sessions()
            try:
                yield session
            finally:
                session.close()

        api_main.app.dependency_overrides[get_db] = get_test_db
        cls.api = TestClient(api_main.app)

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "api"):
            cls.api.close()
        api_main.app.dependency_overrides.pop(get_db, None)
        if hasattr(cls, "client"):
            cls.client.close()
        if hasattr(cls, "clickhouse_migrator_client"):
            cls.clickhouse_migrator_client.close()
        if hasattr(cls, "engine"):
            cls.engine.dispose()
        if hasattr(cls, "old_clickhouse_settings"):
            (ch_settings.clickhouse_host, ch_settings.clickhouse_port,
             ch_settings.sentinel_clickhouse_user, ch_settings.sentinel_clickhouse_password,
             ch_settings.clickhouse_database) = cls.old_clickhouse_settings
        if hasattr(cls, "old_app_database_url"):
            app_settings.database_url = cls.old_app_database_url

    def test_postgres_migrated_schema_creates_and_queries_records(self):
        with self.sessions() as session:
            record = session.scalar(select(Server).where(Server.name == self.server_name))
            agent = session.scalar(select(Agent).where(Agent.public_id == self.agent_id))
        self.assertIsNotNone(record)
        self.assertIsNotNone(agent)

    def test_database_roles_have_separated_effective_privileges(self):
        from sqlalchemy import text

        with self.engine.connect() as connection:
            runtime = connection.execute(text("""
                SELECT current_user, r.rolsuper, r.rolcreatedb, r.rolcreaterole,
                       has_schema_privilege(current_user, 'public', 'CREATE') AS schema_create,
                       has_database_privilege(current_user, current_database(), 'CREATE') AS database_create
                FROM pg_roles r WHERE r.rolname = current_user
            """)).one()
        self.assertEqual(runtime.current_user, make_url(self.database_url).username)
        self.assertFalse(runtime.rolsuper)
        self.assertFalse(runtime.rolcreatedb)
        self.assertFalse(runtime.rolcreaterole)
        self.assertFalse(runtime.schema_create)
        self.assertFalse(runtime.database_create)
        with self.engine.connect() as connection:
            self.assertTrue(connection.execute(text(
                "SELECT has_table_privilege(current_user, 'alembic_version', 'SELECT')"
            )).scalar_one())
            self.assertFalse(connection.execute(text(
                "SELECT has_table_privilege(current_user, 'alembic_version', 'UPDATE')"
            )).scalar_one())

        migrator_engine = create_engine(self.migrator_database_url, connect_args={"connect_timeout": 3})
        try:
            with migrator_engine.connect() as connection:
                migration = connection.execute(text("""
                    SELECT current_user, r.rolsuper, r.rolcreatedb, r.rolcreaterole,
                           has_schema_privilege(current_user, 'public', 'CREATE') AS schema_create,
                           has_database_privilege(current_user, current_database(), 'CREATE') AS database_create
                    FROM pg_roles r WHERE r.rolname = current_user
                """)).one()
            self.assertEqual(migration.current_user, make_url(self.migrator_database_url).username)
            self.assertFalse(migration.rolsuper)
            self.assertFalse(migration.rolcreatedb)
            self.assertFalse(migration.rolcreaterole)
            self.assertTrue(migration.schema_create)
            self.assertFalse(migration.database_create)
        finally:
            migrator_engine.dispose()

    def test_clickhouse_runtime_grants_are_read_insert_only(self):
        grants = [str(row[0]).upper() for row in self.client.query("SHOW GRANTS FOR CURRENT_USER").result_rows]
        rendered = " ".join(grants)
        self.assertIn("SELECT", rendered)
        self.assertIn("INSERT", rendered)
        for forbidden in ("CREATE USER", "ALTER USER", "GRANT OPTION", "CREATE TABLE", "ALTER TABLE"):
            self.assertNotIn(forbidden, rendered)

    def test_fastapi_authenticates_and_ingests_event_for_clickhouse_readback(self):
        bad = self.api.post("/api/v1/agents/heartbeat", headers={
            "X-Agent-ID": self.agent_id, "X-Agent-Token": "invalid-token-value-".ljust(32, "x"),
        }, json={})
        self.assertEqual(bad.status_code, 401)

        event_id = str(uuid.uuid4())
        response = self.api.post(
            "/api/v1/agents/events",
            headers={"X-Agent-ID": self.agent_id, "X-Agent-Token": self.token},
            json={"events": [{
                "event_id": event_id,
                "source": "integration-test",
                "event_type": "probe",
                "severity": "info",
                "event_time": "2026-12-02T00:00:00Z",
                "payload": {"integration": True},
            }]},
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.json()["accepted"], 1)
        rows = self.client.query(
            "SELECT count() FROM security_events WHERE event_id = {event_id:String}",
            parameters={"event_id": event_id},
        ).result_rows
        self.assertEqual(rows[0][0], 1)

    def test_agent_revocation_is_enforced_against_real_postgres(self):
        revoked_id = str(uuid.uuid4())
        revoked_token = generate_token()
        with self.sessions() as session:
            server = session.scalar(select(Server).where(Server.name == self.server_name))
            session.add(Agent(public_id=revoked_id, server_id=server.id,
                              token_hash=hash_token(revoked_token),
                              revoked_at=datetime.now(timezone.utc)))
            session.commit()
        response = self.api.post("/api/v1/agents/heartbeat", headers={
            "X-Agent-ID": revoked_id, "X-Agent-Token": revoked_token,
        }, json={})
        self.assertEqual(response.status_code, 401)

    def test_wazuh_sync_persists_checkpoint_and_writes_normalized_clickhouse_record(self):
        now = datetime.now(timezone.utc)
        item = WazuhAlert(
            event_id="wazuh-event", wazuh_document_id=str(uuid.uuid4()),
            wazuh_index="wazuh-alerts-4.x-integration", agent_id="007",
            agent_name="integration-host", event_time=now - timedelta(seconds=10),
            ingestion_time=now, rule_id="5710", rule_level=8,
            rule_description="integration event", source_ip="203.0.113.7",
            raw_event={"integration": True},
        )

        class MockIndexer:
            max_range_days = 31
            client = type("Client", (), {"close_point_in_time": lambda self, _pit: None})()
            def alerts(self, _query, *, page_size, pit_id=None, search_after=None):
                return AlertPage(items=[item], pit_id="test-pit")

        with self.sessions() as session:
            result = WazuhSyncService(
                session, MockIndexer(), insert_wazuh_alerts,
                overlap_seconds=0, page_size=10, now=lambda: now,
            ).run(date_from=now - timedelta(minutes=1), date_to=now)
            self.assertEqual(result.events_inserted, 1)
            # Query using the deterministic key stored by the sync transformer.
            from app.integrations.wazuh.sync.transform import deterministic_event_id
            row = self.client.query(
                "SELECT wazuh_document_id, rule_id, source_ip, raw_event, wazuh_ingestion_time FROM security_events WHERE event_id = {event_id:String}",
                parameters={"event_id": deterministic_event_id(item.wazuh_index, item.wazuh_document_id)},
            ).result_rows
            self.assertEqual(row[0][0:3], (item.wazuh_document_id, "5710", "203.0.113.7"))
            self.assertIn("integration", row[0][3])
            self.assertIsNotNone(row[0][4])


if __name__ == "__main__":
    unittest.main()
