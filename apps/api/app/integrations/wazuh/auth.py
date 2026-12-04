import base64
import json
import threading
import time
from typing import Any

import httpx

from app.integrations.wazuh.exceptions import (
    WazuhAuthenticationError,
    WazuhProtocolError,
    WazuhUnavailableError,
)


class WazuhTokenManager:
    """Obtains and refreshes Wazuh JWTs; the token never leaves this object."""

    def __init__(self, base_url: str, username: str, password: str,
                 http: httpx.Client, renew_before_seconds: int = 30):
        self._base_url = base_url.rstrip("/")
        self._username = username
        self._password = password
        self._http = http
        self._renew_before = renew_before_seconds
        self._token: str | None = None
        self._expires_at = 0.0
        self._lock = threading.Lock()

    def token(self, force_refresh: bool = False) -> str:
        with self._lock:
            if force_refresh or not self._token or time.time() >= self._expires_at - self._renew_before:
                self._authenticate()
            assert self._token is not None
            return self._token

    def _authenticate(self) -> None:
        try:
            response = self._http.post(
                f"{self._base_url}/security/user/authenticate",
                auth=(self._username, self._password),
            )
            response.raise_for_status()
            payload: Any = response.json()
        except httpx.TimeoutException as exc:
            raise WazuhUnavailableError("Wazuh authentication timed out") from None
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code in (401, 403):
                raise WazuhAuthenticationError("Wazuh credentials were rejected") from None
            raise WazuhUnavailableError("Wazuh authentication request failed") from None
        except (httpx.RequestError, ValueError):
            raise WazuhUnavailableError("Wazuh authentication is unavailable") from None

        token = payload.get("data", {}).get("token") if isinstance(payload, dict) else None
        if not isinstance(token, str) or not token:
            raise WazuhProtocolError("Wazuh authentication response did not contain a token")
        self._token = token
        self._expires_at = _jwt_expiry(token) or (time.time() + 600)


def _jwt_expiry(token: str) -> float | None:
    try:
        segment = token.split(".")[1]
        decoded = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
        exp = json.loads(decoded).get("exp")
        return float(exp) if exp is not None else None
    except (IndexError, ValueError, TypeError, json.JSONDecodeError):
        return None
