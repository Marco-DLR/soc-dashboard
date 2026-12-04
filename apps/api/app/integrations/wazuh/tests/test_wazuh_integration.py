import base64
import json
import ssl
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

sys.path.insert(0, str(Path(__file__).resolve().parents[4]))

from app.db import Base
from app.integrations.wazuh.auth import WazuhTokenManager
from app.integrations.wazuh.client import WazuhClient
from app.integrations.wazuh.exceptions import (
    WazuhAuthenticationError,
    WazuhAuthorizationError,
    WazuhConfigurationError,
    WazuhProtocolError,
    WazuhUnavailableError,
    WazuhUnsupportedFeature,
)
from app.integrations.wazuh.service import WazuhService
from app.models import WazuhIntegrationState


def jwt(exp):
    payload = base64.urlsafe_b64encode(json.dumps({"exp": exp}).encode()).decode().rstrip("=")
    return f"header.{payload}.signature"


class WazuhClientTests(unittest.TestCase):
    def client(self, handler):
        transport = httpx.MockTransport(handler)
        http = httpx.Client(transport=transport, verify=True, timeout=0.1)
        return WazuhClient("https://localhost:55000", "reader", "secret", http=http), http

    def test_authentication_and_bearer(self):
        calls = []
        def handle(request):
            calls.append(request)
            if request.url.path.endswith("authenticate"):
                self.assertEqual(request.method, "POST")
                self.assertEqual(request.headers["authorization"].startswith("Basic "), True)
                return httpx.Response(200, json={"data": {"token": jwt(time.time() + 300)}, "error": 0})
            self.assertEqual(request.method, "GET")
            self.assertIn("Bearer ", request.headers["authorization"])
            return httpx.Response(200, json={"data": {"api_version": "4.14.10"}, "error": 0})
        client, http = self.client(handle)
        self.assertEqual(client.get("/")["api_version"], "4.14.10")
        self.assertEqual([r.method for r in calls], ["POST", "GET"])
        http.close()

    def test_expired_token_renews_before_request(self):
        auth_count = 0
        def handle(request):
            nonlocal auth_count
            if request.url.path.endswith("authenticate"):
                auth_count += 1
                exp = time.time() + 5 if auth_count == 1 else time.time() + 500
                return httpx.Response(200, json={"data": {"token": jwt(exp)}, "error": 0})
            return httpx.Response(200, json={"data": {"affected_items": []}, "error": 0})
        client, http = self.client(handle)
        client.get("/agents")
        client.get("/agents")
        self.assertEqual(auth_count, 2)
        http.close()

    def test_401_refreshes_once(self):
        auth_count = 0
        get_count = 0
        def handle(request):
            nonlocal auth_count, get_count
            if request.url.path.endswith("authenticate"):
                auth_count += 1
                return httpx.Response(200, json={"data": {"token": jwt(time.time() + 500)}, "error": 0})
            get_count += 1
            if get_count == 1:
                return httpx.Response(401)
            return httpx.Response(200, json={"data": {"affected_items": []}, "error": 0})
        client, http = self.client(handle)
        self.assertEqual(client.get("/agents")["affected_items"], [])
        self.assertEqual((auth_count, get_count), (2, 2))
        http.close()

    def test_http_errors_timeout_and_incomplete_response(self):
        for status, error in ((401, WazuhAuthenticationError), (403, WazuhAuthorizationError), (503, WazuhUnavailableError)):
            def handle(request, status=status):
                if request.url.path.endswith("authenticate"):
                    return httpx.Response(200, json={"data": {"token": jwt(time.time() + 300)}, "error": 0})
                return httpx.Response(status)
            client, http = self.client(handle)
            with self.assertRaises(error):
                client.get("/manager/status")
            http.close()

        def timeout(request):
            if request.url.path.endswith("authenticate"):
                return httpx.Response(200, json={"data": {"token": jwt(time.time() + 300)}, "error": 0})
            raise httpx.ReadTimeout("secret-free timeout", request=request)
        client, http = self.client(timeout)
        with self.assertRaises(WazuhUnavailableError):
            client.get("/agents")
        http.close()

        def malformed(request):
            if request.url.path.endswith("authenticate"):
                return httpx.Response(200, json={"data": {"token": jwt(time.time() + 300)}, "error": 0})
            return httpx.Response(200, json={"unexpected": []})
        client, http = self.client(malformed)
        with self.assertRaises(WazuhProtocolError):
            client.get("/agents")
        http.close()

    def test_tls_validation_cannot_be_disabled(self):
        with self.assertRaises(ValueError):
            WazuhClient("http://localhost:55000", "reader", "secret")
        with self.assertRaises(ValueError):
            WazuhClient("https://reader:secret@localhost:55000", "reader", "secret")
        with self.assertRaises(ValueError):
            WazuhClient("https://localhost:55000", "reader", "secret", verify=False)
        unverified = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        unverified.check_hostname = False
        unverified.verify_mode = ssl.CERT_NONE
        with self.assertRaises(ValueError):
            WazuhClient("https://localhost:55000", "reader", "secret", verify=unverified)
        with self.assertRaises(ValueError):
            WazuhClient("https://manager.example.test:55000", "reader", "secret")
        with self.assertRaises(WazuhConfigurationError):
            WazuhClient.from_settings(type("Settings", (), {
                "wazuh_api_url": None, "wazuh_api_username": None,
                "wazuh_api_password": None,
            })())
        client, http = self.client(lambda _request: httpx.Response(200, json={"data": {}, "error": 0}))
        self.assertTrue(http._transport)
        http.close()
        trusted = WazuhClient("https://localhost:55000", "reader", "secret", uds_path="/tmp/wazuh-api.sock")
        self.assertEqual(trusted._http._transport._pool._ssl_context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(trusted._http._transport._pool._ssl_context.check_hostname)
        trusted.close()

    def test_invalid_basic_credentials_are_not_exposed(self):
        def handle(request):
            return httpx.Response(401, text="password must never escape")
        client, http = self.client(handle)
        with self.assertRaises(WazuhAuthenticationError) as raised:
            client.get("/agents")
        self.assertNotIn("password", str(raised.exception))
        http.close()


class WazuhServiceTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite:///:memory:")
        Base.metadata.create_all(self.engine)
        self.sessions = sessionmaker(bind=self.engine)

    def tearDown(self):
        self.engine.dispose()

    def test_pagination_empty_agents_disconnected_status_and_state(self):
        class Client:
            def __init__(self): self.calls = []
            def get(self, path, params=None):
                self.calls.append((path, params))
                if path == "/agents" and params and params.get("agents_list"):
                    return {"affected_items": [{"status": "disconnected"}], "total_affected_items": 1}
                if path == "/agents": return {"affected_items": [], "total_affected_items": 0}
                if path == "/manager/info": return {"version": "4.14.10"}
                if path == "/": return {"api_version": "4.14.10"}
                return {"affected_items": []}
        client = Client()
        service = WazuhService(client, self.sessions)
        page = service.agents(offset=10, limit=20, status="disconnected", search="edge")
        self.assertEqual((page.items, page.total, page.offset, page.limit), ([], 0, 10, 20))
        self.assertEqual(client.calls[0][1], {"offset": 10, "limit": 20, "status": "disconnected", "search": "edge"})
        with self.assertRaises(ValueError):
            service.agents(limit=100000)
        self.assertEqual(service.agent_status("001")["status"], "disconnected")
        service.version()
        state = service.state()
        self.assertEqual(state.status, "available")
        self.assertEqual(state.wazuh_version, "4.14.10")
        self.assertIsNotNone(state.last_sync_at)

    def test_inventory_whitelist_and_vulnerability_endpoint_unavailable(self):
        class Client:
            def get(self, path, params=None):
                return {"affected_items": [{"name": "pkg"}], "total_affected_items": 1}
        service = WazuhService(Client())
        self.assertEqual(service.inventory("001", "packages").items, [{"name": "pkg"}])
        with self.assertRaises(ValueError):
            service.inventory("001", "../../secret")
        with self.assertRaises(WazuhUnsupportedFeature):
            service.vulnerabilities("001")

    def test_incomplete_agent_response_and_failure_state(self):
        class Client:
            def get(self, *_args, **_kwargs): return {"affected_items": "bad"}
        service = WazuhService(Client(), self.sessions)
        self.assertEqual(service.agents().items, [])
        class FailedClient:
            def get(self, *_args, **_kwargs): raise WazuhUnavailableError("offline")
        failed = WazuhService(FailedClient(), self.sessions)
        with self.assertRaises(WazuhUnavailableError):
            failed.version()
        self.assertEqual(failed.state().status, "unavailable")
        self.assertEqual(failed.state().last_error_code, "WazuhUnavailableError")


if __name__ == "__main__":
    unittest.main()
