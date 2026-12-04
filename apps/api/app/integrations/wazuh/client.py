from typing import Any
from urllib.parse import urlparse

import httpx

from app.integrations.wazuh.auth import WazuhTokenManager
from app.integrations.wazuh.exceptions import (
    WazuhConfigurationError,
    WazuhAuthenticationError,
    WazuhAuthorizationError,
    WazuhProtocolError,
    WazuhUnavailableError,
)


class WazuhClient:
    """Minimal read-only Wazuh API client. Auth is the sole non-GET operation."""

    def __init__(self, base_url: str, username: str, password: str, *,
                 verify: bool | str = True, timeout_seconds: float = 10.0,
                 http: httpx.Client | None = None):
        parsed = urlparse(base_url)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
                or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
            raise ValueError("Wazuh API URL must be an HTTPS origin without embedded credentials")
        if verify is False:
            raise ValueError("TLS verification cannot be disabled")
        self.base_url = base_url.rstrip("/")
        self._http = http or httpx.Client(verify=verify, timeout=httpx.Timeout(timeout_seconds), follow_redirects=False)
        self._owns_http = http is None
        self._tokens = WazuhTokenManager(self.base_url, username, password, self._http)

    @classmethod
    def from_settings(cls, settings):
        if not settings.wazuh_api_url or not settings.wazuh_api_username or not settings.wazuh_api_password:
            raise WazuhConfigurationError("Wazuh API URL and credentials are required")
        verify: bool | str = settings.wazuh_api_ca_bundle or True
        return cls(settings.wazuh_api_url, settings.wazuh_api_username,
                   settings.wazuh_api_password, verify=verify,
                   timeout_seconds=settings.wazuh_api_timeout_seconds)

    def get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        if not path.startswith("/") or path.startswith("//"):
            raise ValueError("Wazuh path must be an absolute API path")
        for attempt in range(2):
            token = self._tokens.token(force_refresh=attempt == 1)
            try:
                response = self._http.get(
                    f"{self.base_url}{path}", params=params,
                    headers={"Authorization": f"Bearer {token}"},
                )
                if response.status_code == 401 and attempt == 0:
                    continue
                response.raise_for_status()
                result = response.json()
            except httpx.TimeoutException:
                raise WazuhUnavailableError("Wazuh API request timed out") from None
            except httpx.HTTPStatusError as exc:
                status = exc.response.status_code
                if status == 401:
                    raise WazuhAuthenticationError("Wazuh rejected the access token") from None
                if status == 403:
                    raise WazuhAuthorizationError("Wazuh denied this read operation") from None
                if status == 404:
                    raise WazuhProtocolError("Wazuh API endpoint is unavailable") from None
                raise WazuhUnavailableError("Wazuh API request failed") from None
            except (httpx.RequestError, ValueError):
                raise WazuhUnavailableError("Wazuh API is unavailable") from None
            if not isinstance(result, dict) or not isinstance(result.get("data"), dict):
                raise WazuhProtocolError("Wazuh returned an incomplete response")
            if result.get("error", 0) != 0:
                raise WazuhProtocolError("Wazuh returned an API error")
            return result["data"]
        raise WazuhAuthenticationError("Wazuh rejected the refreshed access token")

    def close(self) -> None:
        if self._owns_http:
            self._http.close()

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        self.close()
