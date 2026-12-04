import asyncio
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
from ipaddress import ip_address
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


ROOT = Path(__file__).resolve().parents[6]
sys.path.insert(0, str(ROOT / "apps" / "api"))
sys.path.insert(0, str(ROOT / "infra" / "systemd"))

from app.integrations.wazuh.client import WazuhClient  # noqa: E402
from app.integrations.wazuh.exceptions import WazuhUnavailableError  # noqa: E402
from app.integrations.wazuh.indexer.client import WazuhIndexerClient  # noqa: E402
from app.integrations.wazuh.indexer.exceptions import IndexerUnavailableError  # noqa: E402
from sentinel_wazuh_local_relay import _start_local_relays, stop_local_relays  # noqa: E402


def _certificate(ca_key, ca_cert, names, cert_path, key_path):
    now = datetime.now(timezone.utc)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "local-wazuh-test")])
    sans = [x509.DNSName(name) if isinstance(name, str) else x509.IPAddress(name) for name in names]
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(ca_cert.subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName(sans), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256()))
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))


@unittest.skipUnless(hasattr(socket, "AF_UNIX"), "AF_UNIX sockets are unavailable on this platform")
class LocalSocketTLSIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        now = datetime.now(timezone.utc)
        self.ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Sentinel local test CA")])
        self.ca_cert = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
                        .public_key(self.ca_key.public_key()).serial_number(x509.random_serial_number())
                        .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=2))
                        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                            key_encipherment=False, data_encipherment=False, key_agreement=False,
                            key_cert_sign=True, crl_sign=True, encipher_only=None, decipher_only=None), critical=True)
                        .sign(self.ca_key, hashes.SHA256()))
        self.ca_path = self.root / "trusted-ca.pem"
        self.ca_path.write_bytes(self.ca_cert.public_bytes(serialization.Encoding.PEM))
        self.sni_names = []
        self.servers = []
        self.server_threads = []
        self.relays = []
        self._write_server_cert("good", ["localhost", ip_address("127.0.0.1")], self.ca_key, self.ca_cert)
        self._write_server_cert("wrong-name", ["localhost"], self.ca_key, self.ca_cert)
        other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        other_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Untrusted test CA")])
        other_ca = (x509.CertificateBuilder().subject_name(other_name).issuer_name(other_name)
                    .public_key(other_key.public_key()).serial_number(x509.random_serial_number())
                    .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=2))
                    .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                    .sign(other_key, hashes.SHA256()))
        self._write_server_cert("untrusted", [ip_address("127.0.0.1")], other_key, other_ca)
        self._start_https_server("good")
        self._start_https_server("wrong-name")
        self._start_https_server("untrusted")
        self.socket_dirs = [self.root / name for name in ("good-sockets", "wrong-sockets", "untrusted-sockets")]
        for directory in self.socket_dirs:
            directory.mkdir()
            directory.chmod(0o750)
        self.good_dir, self.wrong_dir, self.untrusted_dir = self.socket_dirs
        self.relays = [
            _start_local_relays(self.good_dir, {
                "wazuh-api.sock": self.servers[0].server_port,
                "wazuh-indexer.sock": self.servers[0].server_port,
            }),
            _start_local_relays(self.wrong_dir, {"wazuh-indexer.sock": self.servers[1].server_port}),
            _start_local_relays(self.untrusted_dir, {"wazuh-indexer.sock": self.servers[2].server_port}),
        ]
        self.relay_servers = [server for pair in self.relays for server in pair]
        self.relay_threads = [threading.Thread(target=server.serve_forever, daemon=True)
                              for server in self.relay_servers]
        for thread in self.relay_threads:
            thread.start()

    async def asyncTearDown(self):
        for servers, directory in zip(self.relays, self.socket_dirs):
            stop_local_relays(servers, directory)
        for thread in self.relay_threads:
            thread.join(timeout=2)
        for server in self.servers:
            server.shutdown()
            server.server_close()
        for thread in self.server_threads:
            thread.join(timeout=2)
        self.temp.cleanup()

    def _write_server_cert(self, name, names, ca_key, ca_cert):
        _certificate(ca_key, ca_cert, names,
                     self.root / f"{name}.crt", self.root / f"{name}.key")

    def _start_https_server(self, name):
        sni_names = self.sni_names

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                self._respond({"data": {"token": _test_jwt()}, "error": 0})

            def do_GET(self):
                if self.path == "/" and self.headers.get("Authorization", "").startswith("Bearer "):
                    body = {"data": {"api_version": "4.14.10"}, "error": 0}
                else:
                    body = {"name": "local-indexer", "cluster_name": "test",
                            "version": {"number": "2.19.6"}}
                self._respond(body)

            def _respond(self, value):
                raw = json.dumps(value).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *_args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(self.root / f"{name}.crt"), str(self.root / f"{name}.key"))
        context.set_servername_callback(lambda _sock, server_name, _ctx: sni_names.append(server_name))
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.servers.append(server)
        self.server_threads.append(thread)

    async def test_api_localhost_and_indexer_ip_san_validate_tls_over_unix_sockets(self):
        verify = ssl.create_default_context(cafile=str(self.ca_path))
        self.assertEqual(verify.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(verify.check_hostname)
        api = WazuhClient("https://localhost:55000", "reader", "test-only", verify=verify,
                          timeout_seconds=2, uds_path=str(self.good_dir / "wazuh-api.sock"))
        indexer_verify = ssl.create_default_context(cafile=str(self.ca_path))
        indexer = WazuhIndexerClient("https://127.0.0.1:9200", "reader", "test-only",
                                     verify=indexer_verify, timeout_seconds=2,
                                     uds_path=str(self.good_dir / "wazuh-indexer.sock"))
        try:
            api_result = await asyncio.to_thread(api.get, "/")
            indexer_result = await asyncio.to_thread(indexer.availability)
            self.assertEqual(api_result["api_version"], "4.14.10")
            self.assertEqual(indexer_result["version"]["number"], "2.19.6")
            self.assertIn("localhost", self.sni_names)
            self.assertEqual(api._http._transport._pool._ssl_context.verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(api._http._transport._pool._ssl_context.check_hostname)
            self.assertEqual(indexer._http._transport._pool._ssl_context.verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(indexer._http._transport._pool._ssl_context.check_hostname)
        finally:
            api.close()
            indexer.close()

    async def test_ip_san_rejects_wrong_identity_and_untrusted_ca(self):
        ca_path = str(self.ca_path)
        wrong = WazuhIndexerClient("https://127.0.0.1:9200", "reader", "test-only",
                                   verify=ssl.create_default_context(cafile=ca_path), timeout_seconds=2,
                                   uds_path=str(self.wrong_dir / "wazuh-indexer.sock"))
        untrusted = WazuhIndexerClient("https://127.0.0.1:9200", "reader", "test-only",
                                       verify=ssl.create_default_context(cafile=ca_path), timeout_seconds=2,
                                       uds_path=str(self.untrusted_dir / "wazuh-indexer.sock"))
        try:
            with self.assertRaises(IndexerUnavailableError):
                await asyncio.to_thread(wrong.availability)
            with self.assertRaises(IndexerUnavailableError):
                await asyncio.to_thread(untrusted.availability)
        finally:
            wrong.close()
            untrusted.close()


class WazuhLocalTlsIdentityTests(unittest.TestCase):
    def test_existing_local_identities_validate_ip_and_localhost_with_trusted_ca(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            now = datetime.now(timezone.utc)
            ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Wazuh local test CA")])
            ca_cert = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
                       .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
                       .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=2))
                       .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                       .sign(ca_key, hashes.SHA256()))
            ca_path = root / "ca.pem"
            ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
            cert_path, key_path = root / "server.crt", root / "server.key"
            _certificate(ca_key, ca_cert, ["localhost", ip_address("127.0.0.1")], cert_path, key_path)

            class Handler(BaseHTTPRequestHandler):
                def do_GET(self):
                    self.send_response(200)
                    self.end_headers()

                def log_message(self, *_args):
                    pass

            server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_context.load_cert_chain(str(cert_path), str(key_path))
            server.socket = server_context.wrap_socket(server.socket, server_side=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                for identity in ("localhost", "127.0.0.1"):
                    context = ssl.create_default_context(cafile=str(ca_path))
                    self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
                    self.assertTrue(context.check_hostname)
                    raw = socket.create_connection(("127.0.0.1", server.server_port), timeout=2)
                    with context.wrap_socket(raw, server_hostname=identity):
                        pass
                context = ssl.create_default_context(cafile=str(ca_path))
                raw = socket.create_connection(("127.0.0.1", server.server_port), timeout=2)
                with self.assertRaises(ssl.SSLCertVerificationError):
                    context.wrap_socket(raw, server_hostname="127.0.0.2")
                untrusted_context = ssl.create_default_context()
                raw = socket.create_connection(("127.0.0.1", server.server_port), timeout=2)
                with self.assertRaises(ssl.SSLCertVerificationError):
                    untrusted_context.wrap_socket(raw, server_hostname="localhost")
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)


def _test_jwt():
    payload = base64.urlsafe_b64encode(json.dumps({"exp": 4_102_444_800}).encode()).decode().rstrip("=")
    return f"header.{payload}.signature"


if __name__ == "__main__":
    unittest.main()
