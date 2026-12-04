import base64
from datetime import datetime, timedelta, timezone
import json
import socket
import ssl
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import httpx
import certifi
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from pydantic import ValidationError

sys.path.insert(0, str(Path(__file__).resolve().parents[5]))

from app.integrations.wazuh.indexer.auth import IndexerBasicAuth  # noqa: E402
from app.integrations.wazuh.indexer.client import WazuhIndexerClient  # noqa: E402
from app.integrations.wazuh.indexer.exceptions import (  # noqa: E402
    IndexerAuthenticationError,
    IndexerAuthorizationError,
    IndexerConfigurationError,
    IndexerIndexNotFound,
    IndexerPitExpired,
    IndexerProtocolError,
    IndexerTimeoutError,
    IndexerUnavailableError,
)
from app.integrations.wazuh.indexer.schemas import AlertQuery  # noqa: E402
from app.integrations.wazuh.indexer.service import WazuhIndexerService  # noqa: E402


def mk_query(**overrides):
    values = {"date_from": "2026-12-01T00:00:00Z", "date_to": "2026-12-02T00:00:00Z"}
    values.update(overrides)
    return AlertQuery(**values)


def hit(doc_id="doc-1", source=None, sort=None):
    return {"_index": "wazuh-alerts-4.x-2026.12.01", "_id": doc_id,
            "_source": source or {}, "sort": sort or ["2026-12-01T12:00:00Z", "event-1", "wazuh-alerts-4.x-2026.12.01"]}


class WazuhIndexerClientTests(unittest.TestCase):
    def client(self, handler):
        http = httpx.Client(transport=httpx.MockTransport(handler), timeout=0.2,
                            auth=IndexerBasicAuth("reader", "password"))
        return WazuhIndexerClient("https://indexer.test:9200", "reader", "password", http=http), http

    def test_basic_auth_availability_and_tls_defaults(self):
        def handler(request):
            expected = base64.b64encode(b"reader:password").decode()
            self.assertEqual(request.headers["authorization"], f"Basic {expected}")
            return httpx.Response(200, json={"name": "node-1", "cluster_name": "wazuh", "version": {"number": "7.10.2"}})
        client, http = self.client(handler)
        self.assertEqual(client.availability()["version"]["number"], "7.10.2")
        http.close()
        tls = WazuhIndexerClient("https://indexer.test:9200", "reader", "password")
        self.assertEqual(tls._http._transport._pool._ssl_context.verify_mode, ssl.CERT_REQUIRED)
        tls.close()
        custom_ca = WazuhIndexerClient("https://indexer.test:9200", "reader", "password",
                                        verify=ssl.create_default_context(cafile=certifi.where()))
        self.assertEqual(custom_ca._http._transport._pool._ssl_context.verify_mode, ssl.CERT_REQUIRED)
        custom_ca.close()

    def test_rejects_http_and_tls_disabled(self):
        with self.assertRaises(ValueError):
            WazuhIndexerClient("http://indexer.test:9200", "reader", "password")
        with self.assertRaises(ValueError):
            WazuhIndexerClient("https://indexer.test:9200", "reader", "password", verify=False)

    def test_from_settings_rejects_incomplete_endpoint_credentials(self):
        settings = SimpleNamespace(
            wazuh_indexer_url="https://wazuh-indexer.sentinel.internal:19200",
            wazuh_indexer_tls_name="wazuh-indexer.sentinel.internal",
            wazuh_indexer_username="reader", wazuh_indexer_password="",
            wazuh_indexer_ca_bundle="", wazuh_indexer_timeout_seconds=10,
        )
        with self.assertRaises(IndexerConfigurationError):
            WazuhIndexerClient.from_settings(settings)

    def test_from_settings_rejects_invalid_endpoint_before_http_client_creation(self):
        settings = SimpleNamespace(
            wazuh_indexer_url="http://wazuh-indexer.sentinel.internal:19200",
            wazuh_indexer_tls_name="wazuh-indexer.sentinel.internal",
            wazuh_indexer_username="reader", wazuh_indexer_password="test-only",
            wazuh_indexer_ca_bundle="", wazuh_indexer_timeout_seconds=2,
        )
        with self.assertRaisesRegex(IndexerConfigurationError, "must use HTTPS"):
            WazuhIndexerClient.from_settings(settings)

    def test_redirect_is_not_followed(self):
        requests = []
        def handler(request):
            requests.append(request)
            return httpx.Response(302, headers={"Location": "https://redirect.invalid/"})
        client, http = self.client(handler)
        with self.assertRaises(IndexerUnavailableError):
            client.availability()
        self.assertEqual(len(requests), 1)
        self.assertEqual(str(requests[0].url), "https://indexer.test:9200/")
        http.close()

    def test_local_tls_validates_dns_san_trust_chain_and_hostname(self):
        now = datetime.now(timezone.utc)
        ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Sentinel D4 test CA")])
        ca_cert = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
                   .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=2))
                   .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                   .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
                   .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                       key_encipherment=False, data_encipherment=False, key_agreement=False,
                       key_cert_sign=True, crl_sign=True, encipher_only=None, decipher_only=None), critical=True)
                   .sign(ca_key, hashes.SHA256()))
        leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        dns_name = "wazuh-indexer.sentinel.internal"
        leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, dns_name)])
        leaf_cert = (x509.CertificateBuilder().subject_name(leaf_name).issuer_name(ca_name)
                     .public_key(leaf_key.public_key()).serial_number(x509.random_serial_number())
                     .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=2))
                     .add_extension(x509.SubjectAlternativeName([x509.DNSName(dns_name)]), critical=False)
                     .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                     .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
                     .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                     .sign(ca_key, hashes.SHA256()))

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                body = json.dumps({"name": "local-test"}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            def log_message(self, *_args):
                pass

        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            ca_path = root / "ca.pem"
            key_path = root / "server-key.pem"
            cert_path = root / "server.pem"
            ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
            key_path.write_bytes(leaf_key.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
            cert_path.write_bytes(leaf_cert.public_bytes(serialization.Encoding.PEM))
            server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_context.load_cert_chain(str(cert_path), str(key_path))
            server.socket = server_context.wrap_socket(server.socket, server_side=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            url = f"https://{dns_name}:{server.server_port}"
            wrong_hostname_url = f"https://other-indexer.sentinel.internal:{server.server_port}"
            original_getaddrinfo = socket.getaddrinfo

            def resolve_test_names(host, port, *args, **kwargs):
                if host in {dns_name, "other-indexer.sentinel.internal"}:
                    return original_getaddrinfo("127.0.0.1", port, *args, **kwargs)
                return original_getaddrinfo(host, port, *args, **kwargs)

            def client_for(endpoint, ca_file=None):
                verify = ssl.create_default_context(cafile=str(ca_file)) if ca_file else True
                return WazuhIndexerClient(endpoint, "reader", "test-only", verify=verify,
                                          timeout_seconds=2)
            try:
                untrusted = client_for(url)
                try:
                    self.assertEqual(untrusted._http._transport._pool._ssl_context.verify_mode, ssl.CERT_REQUIRED)
                    with patch("socket.getaddrinfo", side_effect=resolve_test_names):
                        with self.assertRaises(IndexerUnavailableError):
                            untrusted.availability()
                finally:
                    untrusted.close()
                trusted = client_for(url, ca_path)
                try:
                    context = trusted._http._transport._pool._ssl_context
                    self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
                    self.assertTrue(context.check_hostname)
                    with patch("socket.getaddrinfo", side_effect=resolve_test_names):
                        self.assertEqual(trusted.availability()["name"], "local-test")
                finally:
                    trusted.close()
                wrong_host = client_for(wrong_hostname_url, ca_path)
                try:
                    context = wrong_host._http._transport._pool._ssl_context
                    self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
                    self.assertTrue(context.check_hostname)
                    with patch("socket.getaddrinfo", side_effect=resolve_test_names):
                        with self.assertRaises(IndexerUnavailableError):
                            wrong_host.availability()
                finally:
                    wrong_host.close()
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)

    def test_authentication_failure_connection_failure_timeout_and_http_errors(self):
        for status, expected in ((401, IndexerAuthenticationError), (403, IndexerAuthorizationError), (500, IndexerUnavailableError)):
            def handler(_request, status=status):
                return httpx.Response(status)
            client, http = self.client(handler)
            with self.assertRaises(expected):
                client.availability()
            http.close()

        def connection_error(request):
            raise httpx.ConnectError("private host", request=request)
        client, http = self.client(connection_error)
        with self.assertRaises(IndexerUnavailableError):
            client.availability()
        http.close()

        def timed_out(request):
            raise httpx.ReadTimeout("private host", request=request)
        client, http = self.client(timed_out)
        with self.assertRaises(IndexerTimeoutError):
            client.availability()
        http.close()

    def test_index_not_found_and_invalid_response(self):
        client, http = self.client(lambda _request: httpx.Response(404, json={"error": "missing"}))
        with self.assertRaises(IndexerIndexNotFound):
            client.search({"query": {"match_all": {}}})
        http.close()

    def test_pit_expiration_is_distinguished_from_missing_alert_index(self):
        client, http = self.client(lambda _request: httpx.Response(404, json={
            "error": {"type": "search_context_missing_exception"}, "status": 404,
        }))
        with self.assertRaises(IndexerPitExpired):
            client.search({"pit": {"id": "expired"}})
        http.close()
        client, http = self.client(lambda _request: httpx.Response(200, text="not-json"))
        with self.assertRaises(IndexerProtocolError):
            client.availability()
        http.close()

    def test_only_read_only_health_and_search_operations_allowed(self):
        client, http = self.client(lambda _request: httpx.Response(200, json={}))
        with self.assertRaises(ValueError):
            client._request("DELETE", "/wazuh-alerts-*/_doc/one")
        with self.assertRaises(ValueError):
            client._request("POST", "/_bulk", json={})
        http.close()

    def test_closes_only_the_point_in_time_read_snapshot(self):
        calls = []
        def handler(request):
            calls.append((request.method, request.url.path, request.read()))
            return httpx.Response(200, json={"succeeded": True})
        client, http = self.client(handler)
        client.close_point_in_time("pit-id")
        self.assertEqual(calls[0][0:2], ("DELETE", "/_search/point_in_time"))
        self.assertEqual(calls[0][2], b'{"pit_id":["pit-id"]}')
        http.close()


class WazuhIndexerServiceTests(unittest.TestCase):
    def test_availability_reports_compatibility_version_from_root(self):
        client = Mock()
        client.availability.return_value = {
            "name": "node-1", "cluster_name": "wazuh-cluster",
            "version": {"number": "7.10.2"}, "tagline": "OpenSearch",
        }
        info = WazuhIndexerService(client).availability()
        self.assertEqual(info.reported_version, "7.10.2")
        self.assertEqual(info.node_name, "node-1")

    def test_query_filters_sort_and_index_pattern(self):
        client = Mock()
        client.open_point_in_time.return_value = "pit-1"
        client.search.return_value = {"hits": {"total": {"value": 0, "relation": "eq"}, "hits": []}}
        service = WazuhIndexerService(client)
        page = service.alerts(mk_query(
            agent_id="001", rule_level_min=8, rule_level_max=14, rule_id="5710",
            category="authentication_failed", source_ip="192.0.2.2",
            destination_ip="198.51.100.3", sort_order="asc",
        ), page_size=50)
        self.assertEqual(page.items, [])
        client.open_point_in_time.assert_called_once_with("1m")
        body = client.search.call_args.args[0]
        self.assertEqual(body["pit"]["id"], "pit-1")
        self.assertEqual(body["size"], 50)
        self.assertEqual(body["sort"], [
            {"timestamp": {"order": "asc", "unmapped_type": "date"}},
            {"id": {"order": "asc", "unmapped_type": "keyword", "missing": "_last"}},
            {"_index": {"order": "asc"}},
        ])
        serialized = str(body["query"])
        for expected in ("agent.id", "rule.level", "rule.id", "rule.groups", "data.srcip", "data.dstip"):
            self.assertIn(expected, serialized)

    def test_deep_pagination_search_after_reuses_pit_and_cursor(self):
        client = Mock()
        client.open_point_in_time.return_value = "pit-initial"
        client.search.side_effect = [
            {"pit_id": "pit-updated", "hits": {"total": {"value": 3, "relation": "eq"}, "hits": [
                hit("one", {"timestamp": "2026-12-01T12:00:00Z", "id": "event-a"}, ["2026-12-01T12:00:00Z", "event-a", "wazuh-alerts-4.x-2026.12.01"]),
                hit("two", {"timestamp": "2026-12-01T12:00:00Z", "id": "event-b"}, ["2026-12-01T12:00:00Z", "event-b", "wazuh-alerts-4.x-2026.12.01"]),
            ]}},
            {"hits": {"total": {"value": 3, "relation": "eq"}, "hits": [
                hit("three", {"timestamp": "2026-12-01T11:59:00Z", "id": "event-c"}, ["2026-12-01T11:59:00Z", "event-c", "wazuh-alerts-4.x-2026.12.01"]),
            ]}},
        ]
        service = WazuhIndexerService(client)
        first = service.alerts(mk_query(), page_size=2)
        self.assertEqual(first.next_search_after, ["2026-12-01T12:00:00Z", "event-b", "wazuh-alerts-4.x-2026.12.01"])
        self.assertEqual(first.pit_id, "pit-updated")
        second = service.alerts(mk_query(), page_size=2, pit_id=first.pit_id,
                                search_after=first.next_search_after)
        self.assertEqual([item.wazuh_document_id for item in second.items], ["three"])
        self.assertEqual(client.search.call_args.args[0]["search_after"], first.next_search_after)
        self.assertEqual(client.search.call_args.args[0]["pit"]["id"], "pit-updated")
        self.assertEqual(client.open_point_in_time.call_count, 1)

    def test_search_after_accepts_numeric_epoch_date_sort_values(self):
        client = Mock()
        client.open_point_in_time.return_value = "pit"
        client.search.return_value = {"hits": {"total": 1, "hits": [
            hit("doc", {"id": "event-a", "timestamp": "2026-12-01T12:00:00Z"},
                [1796126400000, "event-a", "wazuh-alerts-4.x-2026.12.01"]),
        ]}}
        page = WazuhIndexerService(client).alerts(mk_query(), page_size=1)
        self.assertEqual(page.next_search_after, [1796126400000, "event-a", "wazuh-alerts-4.x-2026.12.01"])
        WazuhIndexerService(client).alerts(
            mk_query(), pit_id="pit", search_after=page.next_search_after,
        )


    def test_normalizes_optional_fields_and_preserves_raw_source(self):
        source = {
            "id": "event-1", "timestamp": "2026-12-01T10:00:00Z", "@timestamp": "2026-12-01T10:00:01Z",
            "agent": {"id": "001", "name": "host-1"},
            "rule": {"id": "5710", "level": 10, "description": "Login failed", "groups": ["authentication", "failed"]},
            "data": {"srcip": "203.0.113.4", "dstip": "10.0.0.4", "dstuser": "alice"},
        }
        client = Mock()
        client.open_point_in_time.return_value = "pit"
        client.search.return_value = {"hits": {"total": {"value": 1}, "hits": [hit("idx-doc", source)]}}
        alert = WazuhIndexerService(client).alerts(mk_query()).items[0]
        self.assertEqual(alert.event_id, "event-1")
        self.assertEqual(alert.wazuh_document_id, "idx-doc")
        self.assertEqual(alert.agent_id, "001")
        self.assertEqual(alert.rule_level, 10)
        self.assertEqual(alert.source_ip, "203.0.113.4")
        self.assertEqual(alert.destination_ip, "10.0.0.4")
        self.assertEqual(alert.category, ["authentication", "failed"])
        self.assertEqual(alert.raw_event, source)

        client.search.return_value = {"hits": {"total": 0, "hits": [hit("partial", {})]}}
        partial = WazuhIndexerService(client).alerts(mk_query()).items[0]
        for field in ("event_id", "agent_id", "event_time", "ingestion_time", "rule_id", "rule_level", "rule_description", "source_ip", "destination_ip", "user", "category"):
            self.assertIsNone(getattr(partial, field), field)
        self.assertIsNone(WazuhIndexerService(client).alerts(mk_query()).next_search_after)

    def test_repeated_events_remain_distinct_by_indexer_document_id(self):
        client = Mock()
        client.open_point_in_time.return_value = "pit"
        repeated = {"id": "same-event-id", "timestamp": "2026-12-01T10:00:00Z"}
        client.search.return_value = {"hits": {"total": 2, "hits": [
            hit("doc-a", repeated, ["2026-12-01T10:00:00Z", "same-event-id", "wazuh-alerts-4.x-2026.12.01"]),
            hit("doc-b", repeated, ["2026-12-01T10:00:00Z", "same-event-id", "wazuh-alerts-4.x-2026.12.01"]),
        ]}}
        page = WazuhIndexerService(client).alerts(mk_query(), page_size=2)
        self.assertEqual([item.wazuh_document_id for item in page.items], ["doc-a", "doc-b"])
        self.assertIsNone(page.next_search_after)
        self.assertIsNotNone(page.pagination_warning)

    def test_missing_hit_id_and_search_validation(self):
        client = Mock()
        client.open_point_in_time.return_value = "pit"
        client.search.return_value = {"hits": {"total": 1, "hits": [{"_source": {}}]}}
        with self.assertRaises(IndexerProtocolError):
            WazuhIndexerService(client).alerts(mk_query())
        with self.assertRaises(ValueError):
            WazuhIndexerService(client).alerts(mk_query(), page_size=501)
        with self.assertRaises(ValueError):
            WazuhIndexerService(client).alerts(mk_query(), pit_id=None, search_after=["time", "id"])
        with self.assertRaises(ValueError):
            WazuhIndexerService(client, max_range_days=1).alerts(mk_query(
                date_to="2026-12-03T00:00:00Z"
            ))

    def test_query_and_date_validation(self):
        with self.assertRaises(ValidationError):
            mk_query(date_to="2026-11-30T00:00:00Z")
        with self.assertRaises(ValidationError):
            mk_query(date_from="2026-12-01T00:00:00")


if __name__ == "__main__":
    unittest.main()
