import ssl
from typing import Any
import httpx

from app.integrations.wazuh.indexer.auth import IndexerBasicAuth
from app.integrations.wazuh.indexer.exceptions import (
    IndexerAuthenticationError,
    IndexerAuthorizationError,
    IndexerConfigurationError,
    IndexerIndexNotFound,
    IndexerPitExpired,
    IndexerProtocolError,
    IndexerTimeoutError,
    IndexerUnavailableError,
)
from app.indexer_endpoint_validation import validate_indexer_endpoint
from app.tls_validation import ensure_tls_verification_enabled, is_absolute_unix_socket_path


ALERT_INDEX = "wazuh-alerts-*"


class WazuhIndexerClient:
    """Read-only transport for Wazuh Indexer (OpenSearch REST API)."""

    def __init__(self, base_url: str, username: str, password: str, *,
                 verify: bool | ssl.SSLContext = True, timeout_seconds: float = 10.0,
                 uds_path: str | None = None, http: httpx.Client | None = None):
        validate_indexer_endpoint(base_url)
        ensure_tls_verification_enabled(verify)
        if http is None and not is_absolute_unix_socket_path(uds_path):
            raise ValueError("Wazuh Indexer Unix socket path is required")
        self.base_url = base_url.rstrip("/")
        self._auth = IndexerBasicAuth(username, password)
        transport = httpx.HTTPTransport(uds=uds_path, verify=verify, trust_env=False) if http is None else None
        self._http = http or httpx.Client(transport=transport, timeout=httpx.Timeout(timeout_seconds),
                                          follow_redirects=False, trust_env=False, auth=self._auth)
        self._owns_http = http is None

    @classmethod
    def from_settings(cls, settings):
        if settings.wazuh_indexer_url:
            try:
                validate_indexer_endpoint(settings.wazuh_indexer_url)
            except ValueError as exc:
                raise IndexerConfigurationError(str(exc)) from None
        if not settings.wazuh_indexer_url or not settings.wazuh_indexer_username or not settings.wazuh_indexer_password:
            raise IndexerConfigurationError("Wazuh Indexer URL and credentials are required")
        if not is_absolute_unix_socket_path(getattr(settings, "wazuh_indexer_socket_path", None)):
            raise IndexerConfigurationError("Wazuh Indexer local socket is not configured")
        ca_bundle = settings.wazuh_indexer_ca_bundle
        verify = ssl.create_default_context(cafile=ca_bundle) if ca_bundle else True
        return cls(
            settings.wazuh_indexer_url,
            settings.wazuh_indexer_username,
            settings.wazuh_indexer_password,
            verify=verify,
            timeout_seconds=settings.wazuh_indexer_timeout_seconds,
            uds_path=settings.wazuh_indexer_socket_path,
        )

    def availability(self) -> dict[str, Any]:
        return self._request("GET", "/")

    def open_point_in_time(self, keep_alive: str = "1m") -> str:
        data = self._request(
            "POST", f"/{ALERT_INDEX}/_search/point_in_time",
            params={"keep_alive": keep_alive},
        )
        pit_id = data.get("pit_id") or data.get("id")
        if not isinstance(pit_id, str) or not pit_id:
            raise IndexerProtocolError("Wazuh Indexer did not return a point-in-time id")
        return pit_id

    def search(self, body: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/_search", json=body)

    def close_point_in_time(self, pit_id: str) -> None:
        """Release search resources after a completed or abandoned read-only scan."""
        if not pit_id:
            return
        self._request("DELETE", "/_search/point_in_time", json={"pit_id": [pit_id]})

    def _request(self, method: str, path: str, **kwargs) -> dict[str, Any]:
        # Deliberately allow only root discovery and read-only search/PIT creation.
        allowed = (method == "GET" and path == "/") or (
            (method == "POST" and (path == "/_search" or path == f"/{ALERT_INDEX}/_search/point_in_time"))
            or (method == "DELETE" and path == "/_search/point_in_time")
        )
        if not allowed:
            raise ValueError("Indexer client only permits health and read-only search operations")
        try:
            response = self._http.request(method, f"{self.base_url}{path}", **kwargs)
            response.raise_for_status()
            payload = response.json()
        except httpx.TimeoutException:
            raise IndexerTimeoutError("Wazuh Indexer request timed out") from None
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code
            if status == 404 and path == "/_search":
                try:
                    error = exc.response.json().get("error", {})
                    error_type = error.get("type") if isinstance(error, dict) else None
                except (ValueError, AttributeError):
                    error_type = None
                if error_type in {"search_context_missing_exception", "point_in_time_missing_exception"}:
                    raise IndexerPitExpired("Wazuh Indexer search snapshot expired") from None
            if status == 401:
                raise IndexerAuthenticationError("Wazuh Indexer rejected the credentials") from None
            if status == 403:
                raise IndexerAuthorizationError("Wazuh Indexer denied the read operation") from None
            if status == 404:
                raise IndexerIndexNotFound("Wazuh alerts index is unavailable") from None
            raise IndexerUnavailableError("Wazuh Indexer request failed") from None
        except httpx.RequestError:
            raise IndexerUnavailableError("Wazuh Indexer is unavailable") from None
        except ValueError:
            raise IndexerProtocolError("Wazuh Indexer returned invalid JSON") from None
        if not isinstance(payload, dict):
            raise IndexerProtocolError("Wazuh Indexer returned an incomplete response")
        if payload.get("timed_out") is True:
            raise IndexerTimeoutError("Wazuh Indexer search timed out")
        return payload

    def close(self) -> None:
        if self._owns_http:
            self._http.close()

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.close()
