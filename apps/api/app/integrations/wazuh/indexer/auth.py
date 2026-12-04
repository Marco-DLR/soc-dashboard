import httpx


class IndexerBasicAuth(httpx.Auth):
    """Credentials are supplied to HTTPX and never included in repr/log text."""

    def __init__(self, username: str, password: str):
        if not username or not password:
            raise ValueError("Wazuh Indexer credentials are required")
        self._auth = httpx.BasicAuth(username, password)

    def auth_flow(self, request: httpx.Request):
        yield from self._auth.auth_flow(request)

    def __repr__(self) -> str:
        return "IndexerBasicAuth(<redacted>)"
