import ipaddress
from pathlib import Path
import sys
import unittest
from urllib.parse import urlparse

import yaml


ROOT = Path(__file__).resolve().parents[1]
API_ROOT = ROOT / "apps" / "api"
sys.path.insert(0, str(API_ROOT))
from app.config import Settings  # noqa: E402
from pydantic import ValidationError  # noqa: E402


def read_env_example():
    values = {}
    for line in (ROOT / ".env.example").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            values[key] = value
    return values


class D4ComposeAndRelayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
        cls.env = read_env_example()
        cls.services = cls.compose["services"]

    def test_wazuh_relay_uses_only_a_read_only_unix_socket_mount(self):
        api = self.services["api"]
        self.assertNotIn("wazuh_relay", self.compose["networks"])
        self.assertNotIn("extra_hosts", api)
        socket_mount = next(v for v in api["volumes"]
                            if isinstance(v, dict) and v.get("target") == "/run/wazuh-relay")
        self.assertTrue(socket_mount["read_only"])
        self.assertFalse(socket_mount["bind"]["create_host_path"])
        self.assertEqual(self.env["WAZUH_API_SOCKET_PATH"], "/run/wazuh-relay/wazuh-api.sock")
        self.assertEqual(self.env["WAZUH_INDEXER_SOCKET_PATH"], "/run/wazuh-relay/wazuh-indexer.sock")
        self.assertIn("${WAZUH_SOCKET_GID:?", api["group_add"][0])
        relay_members = [name for name, svc in self.services.items()
                         if "/run/wazuh-relay" in [v.get("target") for v in svc.get("volumes", []) if isinstance(v, dict)]]
        self.assertEqual(relay_members, ["api"])

    def test_indexer_url_uses_the_local_ip_san_identity(self):
        self.assertEqual(urlparse(self.env["WAZUH_INDEXER_URL"]).scheme, "https")
        self.assertEqual(urlparse(self.env["WAZUH_INDEXER_URL"]).hostname, "127.0.0.1")
        self.assertEqual(urlparse(self.env["WAZUH_INDEXER_URL"]).port, 9200)
        self.assertNotIn("WAZUH_INDEXER_TLS_NAME", self.services["api"]["environment"])
        self.assertNotIn("WAZUH_INDEXER_TLS_NAME", self.env)

    def test_wazuh_endpoints_allow_only_https_local_tls_identities(self):
        self.assertEqual(urlparse(self.env["WAZUH_API_URL"]).hostname, "localhost")
        self.assertEqual(urlparse(self.env["WAZUH_API_URL"]).port, 55000)

    def test_indexer_endpoint_configuration_rejects_nonlocal_or_wrong_identity(self):
        valid = {
            "app_env": "test",
            "wazuh_indexer_url": "https://127.0.0.1:9200",
            "wazuh_indexer_socket_path": "/run/wazuh-relay/wazuh-indexer.sock",
        }
        Settings(_env_file=None, **valid)
        invalid_urls = (
            "http://127.0.0.1:9200",
            "https://localhost:9200",
            "https://192.168.1.20:9200",
            "https://reader:secret@127.0.0.1:9200",
            "https://127.0.0.1:19200",
        )
        for url in invalid_urls:
            with self.subTest(url=url), self.assertRaises(ValidationError):
                Settings(_env_file=None, **{**valid, "wazuh_indexer_url": url})
        with self.assertRaises(ValidationError) as captured:
            Settings(_env_file=None, **{
                **valid,
                "wazuh_indexer_url": "https://reader:secret@127.0.0.1:9200",
            })
        self.assertNotIn("secret", str(captured.exception))

    def test_manager_api_endpoint_requires_localhost_tls_identity_and_socket(self):
        Settings(_env_file=None, app_env="test", wazuh_api_url="https://localhost:55000",
                 wazuh_api_socket_path="/run/wazuh-relay/wazuh-api.sock")
        for endpoint in (
            "http://localhost:55000", "https://127.0.0.1:55000",
            "https://manager.example.test:55000", "https://localhost:55001",
            "https://reader:secret@localhost:55000",
        ):
            with self.subTest(endpoint=endpoint), self.assertRaises(ValidationError):
                Settings(_env_file=None, app_env="test", wazuh_api_url=endpoint,
                         wazuh_api_socket_path="/run/wazuh-relay/wazuh-api.sock")
        with self.assertRaises(ValidationError):
            Settings(_env_file=None, app_env="test", wazuh_api_url="https://localhost:55000")

    def test_ca_directory_is_read_only_and_ca_paths_are_container_paths(self):
        api = self.services["api"]
        mount = next(v for v in api["volumes"] if isinstance(v, dict) and v.get("target") == "/run/sentinel-ca")
        self.assertTrue(mount["read_only"])
        self.assertFalse(mount["bind"]["create_host_path"])
        self.assertEqual(api["environment"]["WAZUH_API_CA_BUNDLE"], "${WAZUH_API_CA_BUNDLE:-}")
        self.assertEqual(api["environment"]["WAZUH_INDEXER_CA_BUNDLE"], "${WAZUH_INDEXER_CA_BUNDLE:-}")
        self.assertTrue(self.env["WAZUH_API_CA_BUNDLE"].startswith("/run/sentinel-ca/"))
        self.assertTrue(self.env["WAZUH_INDEXER_CA_BUNDLE"].startswith("/run/sentinel-ca/"))

    def test_env_file_is_not_passed_to_database_services(self):
        for name in ("postgres", "clickhouse", "api"):
            self.assertNotIn("env_file", self.services[name])
        postgres_env = set(self.services["postgres"]["environment"])
        clickhouse_env = set(self.services["clickhouse"]["environment"])
        api_env = set(self.services["api"]["environment"])
        self.assertTrue({"POSTGRES_DB", "POSTGRES_USER", "POSTGRES_PASSWORD",
                         "SENTINEL_DB_USER", "SENTINEL_DB_PASSWORD",
                         "SENTINEL_MIGRATOR_USER", "SENTINEL_MIGRATOR_PASSWORD"}.issubset(postgres_env))
        self.assertFalse(any(key.startswith("WAZUH_") for key in postgres_env | clickhouse_env))
        self.assertTrue({
            "WAZUH_API_PASSWORD", "WAZUH_INDEXER_PASSWORD", "SENTINEL_DB_USER",
            "SENTINEL_DB_PASSWORD", "SENTINEL_DB_NAME", "POSTGRES_HOST", "POSTGRES_PORT",
            "SENTINEL_CLICKHOUSE_USER", "SENTINEL_CLICKHOUSE_PASSWORD",
        }.issubset(api_env))
        self.assertTrue({"POSTGRES_USER", "POSTGRES_PASSWORD"}.isdisjoint(api_env))
        self.assertTrue({"CLICKHOUSE_USER", "CLICKHOUSE_PASSWORD"}.isdisjoint(api_env))
        self.assertEqual(set(self.services["postgres"]["environment"]), {
            "POSTGRES_DB", "POSTGRES_USER", "POSTGRES_PASSWORD", "SENTINEL_DB_USER",
            "SENTINEL_DB_PASSWORD", "SENTINEL_MIGRATOR_USER", "SENTINEL_MIGRATOR_PASSWORD",
        })
        self.assertNotIn("DATABASE_URL", api_env)

    def test_database_healthchecks_do_not_put_secrets_in_command_arguments(self):
        integration_compose = yaml.safe_load(
            (ROOT / "docker-compose.integration.yml").read_text(encoding="utf-8")
        )
        healthchecks = [
            self.services["clickhouse"]["healthcheck"],
            integration_compose["services"]["clickhouse-test"]["healthcheck"],
        ]
        for healthcheck in healthchecks:
            rendered = " ".join(str(part) for part in healthcheck["test"])
            self.assertNotIn("PASSWORD", rendered.upper())
            self.assertNotIn("--password", rendered)
            self.assertIn("/ping", rendered)
        self.assertIn("/health/ready", self.services["api"]["healthcheck"]["test"][-1])
        self.assertIn('SELECT 1 FROM security_events LIMIT 0',
                      (API_ROOT / "app" / "main.py").read_text(encoding="utf-8"))
        self.assertTrue(self.services["migrator"]["profiles"] == ["migrations"])
        self.assertTrue({"SENTINEL_MIGRATOR_USER", "SENTINEL_MIGRATOR_PASSWORD"}.issubset(
            self.services["migrator"]["environment"]
        ))
        postgres_test = self.services["postgres"]["healthcheck"]["test"]
        self.assertNotIn("POSTGRES_PASSWORD", " ".join(postgres_test))

    def test_api_image_runs_as_unprivileged_user(self):
        dockerfile = (ROOT / "apps" / "api" / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("USER 10001:10001", dockerfile)

    def test_only_loopback_services_are_published_and_no_indexer_port_is_published(self):
        for name, service in self.services.items():
            for port in service.get("ports", []):
                rendered = str(port)
                self.assertTrue(rendered.startswith("127.0.0.1:"), (name, rendered))
                self.assertNotRegex(rendered, r"(?<!\d)(9200|19200)(?!\d)")
        self.assertNotIn("network_mode", self.services["api"])

    def test_api_and_data_networks_are_split_from_web_and_data_is_internal(self):
        networks = self.compose["networks"]
        self.assertTrue(networks["api_postgres"]["internal"])
        self.assertTrue(networks["api_clickhouse"]["internal"])
        self.assertTrue(networks["web_api"]["internal"])
        self.assertNotIn("internal", networks["monitoring"])
        self.assertIn("api_postgres", self.services["postgres"]["networks"])
        self.assertIn("api_clickhouse", self.services["clickhouse"]["networks"])
        self.assertEqual(self.services["prometheus"]["networks"], ["monitoring"])
        self.assertIn("api_postgres", self.services["api"]["networks"])
        self.assertIn("api_clickhouse", self.services["api"]["networks"])
        self.assertIn("web_api", self.services["api"]["networks"])
        self.assertIn("${SENTINEL_API_CONTAINER_IP", self.services["api"]["networks"]["web_api"]["ipv4_address"])
        subnet = ipaddress.ip_network(self.env["SENTINEL_WEB_API_SUBNET"])
        self.assertIn(ipaddress.ip_address(self.env["SENTINEL_API_CONTAINER_IP"]), subnet)
        self.assertEqual(self.services["web"]["networks"], ["web_api"])
        self.assertEqual(set(self.services["web"].get("networks", [])), {"web_api"})

    def test_web_image_and_api_tls_listener_are_hardened(self):
        web_dockerfile = (ROOT / "apps" / "web" / "Dockerfile").read_text(encoding="utf-8")
        for expected in (
            "AS dependencies", "AS builder", "AS runner", "npm ci", "output: 'standalone'",
            "USER 10001:10001", "HEALTHCHECK", 'CMD ["node", "server.js"]',
        ):
            if expected == "output: 'standalone'":
                self.assertIn(expected, (ROOT / "apps" / "web" / "next.config.ts").read_text(encoding="utf-8"))
            else:
                self.assertIn(expected, web_dockerfile)
        api = self.services["api"]
        self.assertNotIn("api-tls", self.services)
        self.assertIn("${SENTINEL_API_CONTAINER_IP", self.services["web"]["environment"]["SENTINEL_API_INTERNAL_URL"])
        self.assertIn("NODE_EXTRA_CA_CERTS", self.services["web"]["environment"])
        self.assertIn("127.0.0.1:${SENTINEL_API_HOST_PORT:-8443}:8443", api["ports"])
        self.assertEqual(api["environment"]["SENTINEL_API_TLS_CERT_PATH"], "/run/api-tls/tls.crt")
        self.assertEqual(api["environment"]["SENTINEL_API_TLS_KEY_PATH"], "/run/api-tls/tls.key")
        self.assertIn("ssl.create_default_context", api["healthcheck"]["test"][-1])
        self.assertEqual(api["environment"]["SENTINEL_API_TLS_CA_PATH"], "/run/api-tls/ca.pem")
        ca_mount = next(volume for volume in api["volumes"]
                        if isinstance(volume, dict) and volume.get("target") == "/run/api-tls/ca.pem")
        self.assertTrue(ca_mount["read_only"])
        server_runner = (API_ROOT / "run_servers.py").read_text(encoding="utf-8")
        self.assertIn('"--port", "8443"', server_runner)
        self.assertIn('"--ssl-certfile", cert, "--ssl-keyfile", key', server_runner)
        self.assertNotIn("--ssl-cert-reqs", server_runner)

    def test_python_production_lock_is_hashed_and_test_crypto_is_fixed(self):
        dockerfile = (API_ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("requirements.lock", dockerfile)
        self.assertIn("--require-hashes", dockerfile)
        production_lock = (API_ROOT / "requirements.lock").read_text(encoding="utf-8")
        testing_lock = (API_ROOT / "requirements-test.lock").read_text(encoding="utf-8")
        self.assertNotIn("cryptography==50.0.0", production_lock)
        self.assertIn("cryptography==50.0.0", testing_lock)
        self.assertIn("cryptography==50.0.0", (API_ROOT / "requirements-test.txt").read_text(encoding="utf-8"))
        self.assertIn("--hash=sha256:", production_lock)
        self.assertIn("--hash=sha256:", testing_lock)

    def test_prometheus_configuration_has_no_unverified_targets(self):
        local_config = yaml.safe_load((ROOT / "infra" / "prometheus" / "prometheus.yml").read_text(encoding="utf-8"))
        testing_config = yaml.safe_load((ROOT / "infra" / "prometheus" / "prometheus.test.yml").read_text(encoding="utf-8"))
        production_config = yaml.safe_load((ROOT / "infra" / "prometheus" / "prometheus.production.example.yml").read_text(encoding="utf-8"))
        self.assertEqual(local_config["scrape_configs"], [])
        self.assertEqual(testing_config["scrape_configs"], [])
        self.assertEqual(production_config["scrape_configs"], [])
        self.assertIn("PROMETHEUS_CONFIG_HOST_FILE", self.services["prometheus"]["volumes"][0]["source"])

    def test_local_relay_is_unix_socket_only_loopback_and_hardened(self):
        template = (ROOT / "infra" / "systemd" / "sentinel-wazuh-local-relay.service.example").read_text(encoding="utf-8")
        for expected in (
            "User=sentinel-wazuh-relay", "Group=sentinel-wazuh-relay",
            "RuntimeDirectoryMode=0750", "UMask=0007", "StandardOutput=null",
            "NoNewPrivileges=yes", "CapabilityBoundingSet=", "ProtectSystem=strict",
            "RestrictAddressFamilies=AF_UNIX AF_INET", "IPAddressDeny=any", "IPAddressAllow=127.0.0.1",
        ):
            self.assertIn(expected, template)
        self.assertNotIn("0.0.0.0", template)
        self.assertNotIn("WAZUH_INDEXER_PASSWORD", template)
        relay_code = (ROOT / "infra" / "systemd" / "sentinel_wazuh_local_relay.py").read_text(encoding="utf-8")
        self.assertIn('socket.create_connection(("127.0.0.1", self.server.target_port)', relay_code)
        self.assertIn("SOCKET_MODE = 0o660", relay_code)
        self.assertIn("MAX_CONNECTIONS = 32", relay_code)
        self.assertIn("stat.S_IMODE(directory.stat().st_mode) != 0o750", relay_code)
        self.assertNotIn("logging", relay_code.lower())

    def test_environment_example_has_placeholders_not_real_wazuh_credentials(self):
        self.assertTrue(self.env["WAZUH_API_USERNAME"].startswith("REPLACE_WITH_"))
        self.assertTrue(self.env["WAZUH_API_PASSWORD"].startswith("REPLACE_WITH_"))
        self.assertTrue(self.env["WAZUH_INDEXER_USERNAME"].startswith("REPLACE_WITH_"))
        self.assertTrue(self.env["WAZUH_INDEXER_PASSWORD"].startswith("REPLACE_WITH_"))
        subnet = ipaddress.ip_network(self.env["SENTINEL_WEB_API_SUBNET"])
        gateway = ipaddress.ip_address(self.env["SENTINEL_WEB_API_GATEWAY"])
        api_ip = ipaddress.ip_address(self.env["SENTINEL_API_CONTAINER_IP"])
        self.assertIn(gateway, subnet)
        self.assertIn(api_ip, subnet)
        self.assertNotEqual(gateway, api_ip)

    def test_compose_requires_audited_local_network_and_socket_values(self):
        network = self.compose["networks"]["web_api"]["ipam"]["config"][0]
        self.assertIn("${SENTINEL_WEB_API_SUBNET:?", network["subnet"])
        self.assertIn("${SENTINEL_WEB_API_GATEWAY:?", network["gateway"])
        self.assertIn("${SENTINEL_API_CONTAINER_IP:?", self.services["api"]["networks"]["web_api"]["ipv4_address"])
        self.assertIn("${WAZUH_SOCKET_GID:?", self.services["api"]["group_add"][0])
        self.assertFalse(any(key.startswith("WAZUH_RELAY_") for key in self.env))

    def test_api_dockerignore_excludes_tests_and_local_artifacts(self):
        dockerignore = (API_ROOT / ".dockerignore").read_text(encoding="utf-8")
        for pattern in (
            "__pycache__/", "*.pyc", "*.pyo", ".pytest_cache/", ".venv/",
            "tests/", "**/tests/", ".env", "*.tmp", "*.temp", "*.log",
        ):
            self.assertIn(pattern, dockerignore)
        self.assertTrue((API_ROOT / "app" / "config.py").is_file())
        self.assertTrue((API_ROOT / "migrations" / "env.py").is_file())
        gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
        for pattern in ("__pycache__/", "*.pyc", "*.pyo", ".pytest_cache/"):
            self.assertIn(pattern, gitignore)

    def test_web_dockerignore_excludes_all_env_and_build_artifacts(self):
        dockerignore = (ROOT / "apps" / "web" / ".dockerignore").read_text(encoding="utf-8")
        for pattern in (".env*", "**/.env*", "node_modules/", ".next/"):
            self.assertIn(pattern, dockerignore)


if __name__ == "__main__":
    unittest.main()
