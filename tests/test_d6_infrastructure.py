from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "apps" / "api"))

from app.config import settings  # noqa: E402
from app.db import Base, get_db  # noqa: E402
from app.human_auth import create_user  # noqa: E402
from app.infrastructure.routes import get_wazuh_service  # noqa: E402
from app.integrations.wazuh.exceptions import WazuhUnavailableError  # noqa: E402
from app.integrations.wazuh.schemas import WazuhPage, WazuhSyncState  # noqa: E402
from app.main import app  # noqa: E402
from app.models import AuthAuditEvent, Agent, AgentStatus, Server, WazuhIntegrationState, WazuhSyncState as IndexerSyncState  # noqa: E402


class FakeWazuhService:
    def __init__(self, fail=False):
        self.fail = fail
        self.calls = []
        self.client = type("Client", (), {"close": lambda _self: None})()

    def _check(self, name):
        self.calls.append(name)
        if self.fail:
            raise WazuhUnavailableError("Wazuh API request timed out; sensitive-value-must-not-escape")

    def agents(self, *, offset=0, limit=500, status=None, search=None):
        self._check("agents")
        values = [{"id": "007", "name": "wazuh-node", "status": "active", "version": "4.14.10",
                   "lastKeepAlive": "2026-12-03T16:00:00Z", "group": ["default"]},
                  {"name": "incomplete-agent"}]
        if status == "active":
            return WazuhPage(items=[], total=1, offset=0, limit=limit)
        if status == "disconnected":
            return WazuhPage(items=[], total=2, offset=0, limit=limit)
        return WazuhPage(items=values[offset:offset + limit], total=3, offset=offset, limit=limit)

    def manager_status(self):
        self._check("manager_status")
        return [{"wazuh-apid": "running", "wazuh-analysisd": "running"}]

    def version(self):
        self._check("version")
        return {"api": {"api_version": "4.14.10"}, "manager": {"version": "4.14.10", "hostname": "manager"}}

    def state(self):
        return WazuhSyncState(status="available", wazuh_version="4.14.10",
                              last_sync_at=datetime(2026, 12, 3, tzinfo=timezone.utc))


class InfrastructureEndpointTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(self.engine)
        self.Session = sessionmaker(bind=self.engine, autoflush=False, autocommit=False)

        def override_get_db():
            db = self.Session()
            try:
                yield db
            finally:
                db.close()

        app.dependency_overrides[get_db] = override_get_db
        self.wazuh = FakeWazuhService()
        app.dependency_overrides[get_wazuh_service] = lambda: self.wazuh
        self.client = TestClient(app, base_url="https://testserver")
        with self.Session() as db:
            for username, role in (("admin@example.test", "admin"),
                                   ("viewer@example.test", "viewer"),
                                   ("responder@example.test", "responder")):
                db.add(create_user(db, username, "CorrectHorseBattery42", role))
            db.flush()
            alive = datetime.now(timezone.utc) - timedelta(minutes=3)
            server_a = Server(name="edge-a", hostname="edge-a.internal", environment="production",
                              operating_system="Ubuntu 24.04", architecture="x86_64", active=True)
            server_b = Server(name="edge-b", hostname="edge-b.internal", environment="staging",
                              operating_system=None, architecture=None, active=False)
            db.add_all([server_a, server_b])
            db.flush()
            self.server_id = server_a.id
            self.pending_server_id = server_b.id
            agent_a = Agent(public_id="sentinel-001", server_id=server_a.id, token_hash="hash-a",
                            version="0.2.0", last_seen_at=alive)
            agent_b = Agent(public_id="sentinel-002", server_id=server_b.id, token_hash="hash-b")
            agent_revoked = Agent(public_id="sentinel-003", server_id=server_a.id, token_hash="hash-c",
                                  revoked_at=alive)
            db.add_all([agent_a, agent_b, agent_revoked])
            db.flush()
            db.add(AgentStatus(agent_id=agent_a.id, collector="jsonl", status="ok", details={"private": "omit"}))
            db.add(WazuhIntegrationState(id=1, status="available", wazuh_version="4.14.10", last_sync_at=alive))
            db.add(IndexerSyncState(source="wazuh_indexer", index_pattern="wazuh-alerts-*", status="idle",
                                    last_success_at=alive))
            db.commit()

    def tearDown(self):
        self.client.close()
        app.dependency_overrides.clear()
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()

    def login(self, role="viewer"):
        username = {"viewer": "viewer@example.test", "responder": "responder@example.test",
                    "admin": "admin@example.test"}[role]
        response = self.client.post("/api/v1/auth/login", json={"username": username,
                                    "password": "CorrectHorseBattery42"},
                                    headers={"Origin": "https://testserver"})
        self.assertEqual(response.status_code, 200)
        return response

    def test_all_human_roles_can_read_and_anonymous_cannot(self):
        paths = ("/api/v1/infrastructure/summary", "/api/v1/infrastructure/servers",
                 "/api/v1/infrastructure/servers/1", "/api/v1/infrastructure/agents/sentinel",
                 "/api/v1/infrastructure/agents/wazuh", "/api/v1/infrastructure/integrations")
        anonymous = TestClient(app, base_url="https://testserver")
        for path in paths:
            self.assertEqual(anonymous.get(path).status_code, 401, path)
        agent_only = TestClient(app, base_url="https://testserver")
        agent_only.headers.update({"X-Agent-ID": "sentinel-001", "X-Agent-Token": "fake-agent-token"})
        self.assertEqual(agent_only.get("/api/v1/infrastructure/servers").status_code, 401)
        agent_only.close()
        anonymous.close()
        for role in ("viewer", "responder", "admin"):
            self.login(role)
            for path in paths:
                response = self.client.get(path)
                self.assertNotEqual(response.status_code, 401, (role, path))
                self.assertNotEqual(response.status_code, 403, (role, path))
                self.assertIn(response.status_code, (200, 404, 503), (role, path, response.text))
            self.client.post("/api/v1/auth/logout", headers={"Origin": "https://testserver"})

    def test_server_inventory_uses_existing_fields_and_marks_missing_liveness_unknown(self):
        self.login()
        response = self.client.get("/api/v1/infrastructure/servers?limit=1")
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["total"], 2)
        self.assertEqual(body["limit"], 1)
        first = body["items"][0]
        self.assertEqual(first["name"], "edge-a")
        self.assertEqual(first["operational_state"], "unknown")
        self.assertEqual(first["sentinel_agent_count"], 2)
        self.assertIsNone(first["ip_address"])
        self.assertIsNone(first["operating_system_version"])
        self.assertEqual(self.client.get("/api/v1/infrastructure/servers?search=edge-b&state=pending").json()["total"], 0)
        detail = self.client.get(f"/api/v1/infrastructure/servers/{self.server_id}").json()
        self.assertEqual(len(detail["sentinel_agents"]), 2)
        self.assertIsNone(detail["cpu_percent"])
        self.assertNotIn("token_hash", str(detail))
        self.assertNotIn("private", str(detail))

    def test_sentinel_agents_include_heartbeat_version_and_explicit_server_fk(self):
        self.login()
        response = self.client.get("/api/v1/infrastructure/agents/sentinel?server_id=1&state=unknown")
        self.assertEqual(response.status_code, 200, response.text)
        item = response.json()["items"][0]
        self.assertEqual(item["public_id"], "sentinel-001")
        self.assertEqual(item["server_name"], "edge-a")
        self.assertEqual(item["version"], "0.2.0")
        self.assertIsNotNone(item["last_heartbeat_at"])
        self.assertIsNone(item["last_successful_send_at"])
        self.assertEqual(item["collectors"], [{"collector": "jsonl", "status": "ok",
                                                  "updated_at": item["collectors"][0]["updated_at"]}])
        self.assertEqual(self.client.get("/api/v1/infrastructure/agents/sentinel?state=revoked").json()["total"], 1)

    def test_wazuh_agents_reuse_d1_service_and_never_guess_server_association(self):
        self.login()
        response = self.client.get("/api/v1/infrastructure/agents/wazuh?limit=10")
        self.assertEqual(response.status_code, 200, response.text)
        body = response.json()
        self.assertEqual(body["api_status"], "available")
        self.assertEqual(body["manager_status"]["wazuh-apid"], "running")
        self.assertEqual(body["manager_version"], "4.14.10")
        self.assertEqual(body["total"], 3)
        self.assertEqual(len(body["items"]), 1)
        self.assertEqual(body["items"][0]["association_status"], "unassociated")
        self.assertIsNone(body["items"][0]["sentinel_server_id"])
        self.assertEqual(body["active_count"], 1)
        self.assertEqual(body["disconnected_count"], 2)
        self.assertIn("manager_status", self.wazuh.calls)
        self.assertIn("version", self.wazuh.calls)
        with self.Session() as db:
            self.assertEqual(db.query(AuthAuditEvent).filter_by(action="infra_wazuh_agents_read", outcome="success").count(), 1)

    def test_integrations_report_unconfigured_sources_and_persisted_wazuh_sync_state(self):
        with patch.object(settings, "wazuh_api_url", None), patch.object(settings, "wazuh_api_username", None), \
                patch.object(settings, "wazuh_api_password", None):
            self.login()
            response = self.client.get("/api/v1/infrastructure/integrations")
        self.assertEqual(response.status_code, 200, response.text)
        values = {item["name"]: item for item in response.json()["items"]}
        self.assertEqual(values["Wazuh"]["status"], "not_configured")
        self.assertEqual(values["Wazuh"]["sync_status"], "idle")
        self.assertEqual(values["Sentinel Agent"]["status"], "unknown")
        for name in ("Prometheus", "Suricata", "CrowdSec"):
            self.assertEqual(values[name]["status"], "not_configured")
            self.assertFalse(values[name]["configured"])

    def test_wazuh_unconfigured_timeout_and_invalid_pagination_are_safe(self):
        self.login()
        app.dependency_overrides[get_wazuh_service] = lambda: None
        unavailable = self.client.get("/api/v1/infrastructure/agents/wazuh")
        self.assertEqual(unavailable.status_code, 503)
        self.assertNotIn("password", unavailable.text.lower())
        self.wazuh = FakeWazuhService(fail=True)
        app.dependency_overrides[get_wazuh_service] = lambda: self.wazuh
        timeout = self.client.get("/api/v1/infrastructure/agents/wazuh")
        self.assertEqual(timeout.status_code, 503)
        self.assertNotIn("sensitive-value", timeout.text)
        with self.Session() as db:
            self.assertEqual(db.query(AuthAuditEvent).filter_by(action="infra_wazuh_agents_read", outcome="failure").count(), 2)
        self.assertEqual(self.client.get("/api/v1/infrastructure/servers?limit=101").status_code, 422)
        self.assertEqual(self.client.get("/api/v1/infrastructure/agents/sentinel?offset=-1").status_code, 422)

    def test_infrastructure_router_has_only_get_operations(self):
        paths = app.openapi()["paths"]
        for path, operations in paths.items():
            if path.startswith("/api/v1/infrastructure"):
                self.assertEqual(set(operations), {"get"}, path)


if __name__ == "__main__":
    unittest.main()
