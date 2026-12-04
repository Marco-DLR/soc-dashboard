import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError


API_ROOT = Path(__file__).resolve().parents[1] / "apps" / "api"
sys.path.insert(0, str(API_ROOT))

from app import routes as api_routes  # noqa: E402
from app.auth import hash_token  # noqa: E402
from app.config import Settings, settings  # noqa: E402
from app.db import get_db  # noqa: E402
from app.middleware import RequestBodyLimitMiddleware  # noqa: E402


class FakeQuery:
    def __init__(self, agent):
        self.agent = agent

    def filter(self, *args, **kwargs):
        return self

    def first(self):
        return self.agent


class FakeDB:
    def __init__(self, agent):
        self.agent = agent
        self.server = SimpleNamespace(hostname="old", operating_system=None, architecture=None)

    def query(self, model):
        return FakeQuery(self.agent)

    def get(self, model, key):
        return self.server

    def commit(self):
        return None


class ApiSecurityLimitTests(unittest.TestCase):
    def setUp(self):
        self.old_limits = (settings.max_batch_size, settings.max_request_body_bytes,
                           settings.max_event_payload_bytes)
        settings.max_batch_size = 2
        settings.max_request_body_bytes = 1024
        settings.max_event_payload_bytes = 32
        self.agent = SimpleNamespace(
            id=1, public_id="agent-test", server_id=7,
            token_hash=hash_token("s" * 48), revoked_at=None,
            version=None, last_seen_at=None,
        )
        self.db = FakeDB(self.agent)
        self.app = FastAPI()
        self.app.add_middleware(RequestBodyLimitMiddleware, max_bytes=settings.max_request_body_bytes)
        self.app.include_router(api_routes.router)

        def get_test_db():
            yield self.db

        self.app.dependency_overrides[get_db] = get_test_db
        self.client = TestClient(self.app)
        self.headers = {"X-Agent-ID": "agent-test", "X-Agent-Token": "s" * 48}

    def tearDown(self):
        self.client.close()
        settings.max_batch_size, settings.max_request_body_bytes, settings.max_event_payload_bytes = self.old_limits

    def event(self, payload=None, event_id="event-0001"):
        return {
            "event_id": event_id,
            "source": "suricata",
            "event_type": "alert",
            "severity": "high",
            "event_time": "2026-01-01T00:00:00Z",
            "payload": payload or {},
        }

    def test_authentication_accepts_valid_agent_credentials(self):
        response = self.client.post("/api/v1/agents/heartbeat", headers=self.headers, json={})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "ok")

    def test_authentication_rejects_invalid_token(self):
        headers = {**self.headers, "X-Agent-Token": "x" * 48}
        response = self.client.post("/api/v1/agents/heartbeat", headers=headers, json={})
        self.assertEqual(response.status_code, 401)

    def test_authentication_rejects_revoked_agent(self):
        self.agent.revoked_at = datetime.now(timezone.utc)
        response = self.client.post("/api/v1/agents/heartbeat", headers=self.headers, json={})
        self.assertEqual(response.status_code, 401)

    def test_heartbeat_and_inventory_update_operational_state(self):
        heartbeat = self.client.post("/api/v1/agents/heartbeat", headers=self.headers,
                                     json={"version": "0.2.0", "hostname": "node-1"})
        inventory = self.client.post("/api/v1/agents/inventory", headers=self.headers,
                                     json={"hostname": "node-1", "operating_system": "Linux"})
        self.assertEqual(heartbeat.status_code, 200)
        self.assertEqual(self.agent.version, "0.2.0")
        self.assertIsNotNone(self.agent.last_seen_at)
        self.assertEqual(inventory.status_code, 200)
        self.assertEqual(self.db.server.hostname, "node-1")

    def test_rejects_event_batch_above_configured_limit(self):
        response = self.client.post("/api/v1/agents/events", headers=self.headers,
                                    json={"events": [self.event(event_id=f"event-{i:04d}") for i in range(3)]})
        self.assertEqual(response.status_code, 413)

    def test_rejects_event_request_body_before_json_validation(self):
        response = self.client.post("/api/v1/agents/events", headers=self.headers,
                                    content=b"{" + b" " * 1100)
        self.assertEqual(response.status_code, 413)

    def test_rejects_chunked_body_as_soon_as_limit_is_exceeded(self):
        messages = [
            {"type": "http.request", "body": b"x" * 800, "more_body": True},
            {"type": "http.request", "body": b"y" * 300, "more_body": True},
        ]
        sent = []

        async def receive():
            return messages.pop(0)

        async def send(message):
            sent.append(message)

        scope = {"type": "http", "method": "POST", "path": "/api/v1/agents/events",
                 "headers": [], "query_string": b"", "scheme": "http", "server": ("test", 80),
                 "client": ("127.0.0.1", 1234), "http_version": "1.1", "asgi": {"version": "3.0"}}
        middleware = RequestBodyLimitMiddleware(self.app, max_bytes=512)
        import asyncio
        asyncio.run(middleware(scope, receive, send))

        self.assertEqual(sent[0]["status"], 413)
        self.assertEqual(len(messages), 1)

    def test_rejects_inconsistent_ingestion_limit_configuration(self):
        with self.assertRaises(ValidationError):
            Settings(app_env="test", max_request_body_bytes=1024, max_event_payload_bytes=2048)

    def test_rejects_individual_payload_above_configured_limit(self):
        response = self.client.post("/api/v1/agents/events", headers=self.headers,
                                    json={"events": [self.event({"message": "x" * 64})]})
        self.assertEqual(response.status_code, 413)

    def test_valid_ingestion_and_storage_errors_have_expected_responses(self):
        with patch.object(api_routes, "insert_events", return_value=1):
            response = self.client.post("/api/v1/agents/events", headers=self.headers,
                                        json={"events": [self.event({"ok": True})]})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["accepted"], 1)

        with patch.object(api_routes, "insert_events", side_effect=RuntimeError("storage offline")):
            failed = self.client.post("/api/v1/agents/events", headers=self.headers,
                                      json={"events": [self.event({"ok": True}, "event-0002")]})
        self.assertEqual(failed.status_code, 503)


if __name__ == "__main__":
    unittest.main()
