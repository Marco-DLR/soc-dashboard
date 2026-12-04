from pathlib import Path
import ipaddress
import socket
import ssl
import sys
from datetime import datetime, timedelta, timezone
import threading
import tempfile
import unittest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import uvicorn

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "apps" / "api"))
from run_servers import build_command  # noqa: E402


async def tls_test_app(scope, receive, send):
    if scope["type"] == "http":
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
        await send({"type": "http.response.body", "body": b"tls-ok"})


class ApiTlsRunnerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tempdir = tempfile.TemporaryDirectory()
        cls.directory = Path(cls.tempdir.name)
        cls.ca_path = cls.directory / "ca.pem"
        cls.cert_path = cls.directory / "api.crt"
        cls.key_path = cls.directory / "api.key"
        cls.wrong_ca_path = cls.directory / "wrong-ca.pem"

        ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Sentinel temporary test CA")])
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        ca_cert = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
                   .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=1))
                   .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                   .sign(ca_key, hashes.SHA256()))

        leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Sentinel local API test")])
        leaf_cert = (x509.CertificateBuilder().subject_name(leaf_name).issuer_name(ca_name)
                     .public_key(leaf_key.public_key()).serial_number(x509.random_serial_number())
                     .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=1))
                     .add_extension(x509.SubjectAlternativeName([
                         x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                         x509.IPAddress(ipaddress.ip_address("192.0.2.10")),
                     ]), critical=False)
                     .sign(ca_key, hashes.SHA256()))

        cls.ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
        cls.cert_path.write_bytes(leaf_cert.public_bytes(serialization.Encoding.PEM))
        cls.key_path.write_bytes(leaf_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ))
        wrong_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        wrong_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Wrong test CA")])
        wrong_cert = (x509.CertificateBuilder().subject_name(wrong_name).issuer_name(wrong_name)
                      .public_key(wrong_key.public_key()).serial_number(x509.random_serial_number())
                      .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=1))
                      .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                      .sign(wrong_key, hashes.SHA256()))
        cls.wrong_ca_path.write_bytes(wrong_cert.public_bytes(serialization.Encoding.PEM))

        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            cls.port = probe.getsockname()[1]
        cls.server = uvicorn.Server(uvicorn.Config(
            tls_test_app, host="127.0.0.1", port=cls.port, log_level="critical",
            ssl_certfile=str(cls.cert_path), ssl_keyfile=str(cls.key_path),
        ))
        cls.thread = threading.Thread(target=cls.server.run, daemon=True)
        cls.thread.start()
        for _ in range(100):
            if cls.server.started:
                break
            if not cls.thread.is_alive():
                raise RuntimeError("Local TLS test server failed to start")
            threading.Event().wait(0.02)
        if not cls.server.started:
            raise RuntimeError("Local TLS test server start timed out")

    @classmethod
    def tearDownClass(cls):
        if getattr(cls, "server", None) is not None:
            cls.server.should_exit = True
            cls.thread.join(timeout=5)
        if getattr(cls, "tempdir", None) is not None:
            cls.tempdir.cleanup()

    def request_tls(self, hostname, ca_path):
        context = ssl.create_default_context(cafile=str(ca_path))
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)
        raw = socket.create_connection(("127.0.0.1", self.port), timeout=2)
        with context.wrap_socket(raw, server_hostname=hostname) as client:
            client.sendall(f"GET /health/live HTTP/1.1\r\nHost: {hostname}\r\nConnection: close\r\n\r\n".encode())
            chunks = []
            while True:
                part = client.recv(4096)
                if not part:
                    break
                chunks.append(part)
            return b"".join(chunks)

    def test_uvicorn_tls_accepts_trusted_ca_and_matching_ip_sans(self):
        response = self.request_tls("127.0.0.1", self.ca_path)
        self.assertIn(b"HTTP/1.1 200 OK", response)
        self.assertIn(b"tls-ok", response)
        response = self.request_tls("192.0.2.10", self.ca_path)
        self.assertIn(b"HTTP/1.1 200 OK", response)

    def test_uvicorn_tls_rejects_ip_san_mismatch_with_trusted_ca(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.request_tls("192.0.2.11", self.ca_path)

    def test_uvicorn_tls_rejects_untrusted_ca(self):
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.request_tls("127.0.0.1", self.wrong_ca_path)

    def test_command_starts_only_https_uvicorn_with_explicit_certificate(self):
        with tempfile.TemporaryDirectory() as directory:
            cert = Path(directory) / "server.crt"
            key = Path(directory) / "server.key"
            cert.write_text("test-cert", encoding="utf-8")
            key.write_text("test-key", encoding="utf-8")

            command = build_command({
                "SENTINEL_API_TLS_CERT_PATH": str(cert),
                "SENTINEL_API_TLS_KEY_PATH": str(key),
            })

            self.assertIn("--port", command)
            self.assertEqual(command[command.index("--port") + 1], "8443")
            self.assertEqual(command[command.index("--ssl-certfile") + 1], str(cert))
            self.assertEqual(command[command.index("--ssl-keyfile") + 1], str(key))
            self.assertNotIn("8000", command)

    def test_missing_tls_configuration_fails_closed(self):
        with self.assertRaisesRegex(RuntimeError, "paths are required"):
            build_command({})

    def test_missing_tls_file_error_does_not_echo_configured_path(self):
        secret_path = "private-certificate-location"
        with self.assertRaises(RuntimeError) as captured:
            build_command({
                "SENTINEL_API_TLS_CERT_PATH": secret_path,
                "SENTINEL_API_TLS_KEY_PATH": secret_path,
            })
        self.assertNotIn(secret_path, str(captured.exception))


if __name__ == "__main__":
    unittest.main()
