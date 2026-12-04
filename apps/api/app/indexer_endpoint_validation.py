import re
from urllib.parse import urlsplit


_DNS_LABEL = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


def validate_indexer_endpoint(url: str, tls_name: str) -> None:
    """Validate the configured relay URL before creating an HTTP client."""
    if not isinstance(tls_name, str) or not tls_name or len(tls_name) > 253:
        raise ValueError("WAZUH_INDEXER_TLS_NAME must be a DNS hostname")
    labels = tls_name.split(".")
    if len(labels) < 2 or any(not _DNS_LABEL.fullmatch(label) for label in labels):
        raise ValueError("WAZUH_INDEXER_TLS_NAME must be a valid DNS hostname")
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except (TypeError, ValueError):
        raise ValueError("WAZUH_INDEXER_URL is invalid") from None
    if parsed.scheme != "https":
        raise ValueError("WAZUH_INDEXER_URL must use HTTPS")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("WAZUH_INDEXER_URL must not contain embedded credentials")
    if parsed.hostname != tls_name or parsed.netloc.split(":", 1)[0] != tls_name:
        raise ValueError("WAZUH_INDEXER_URL hostname must exactly match WAZUH_INDEXER_TLS_NAME")
    if port != 19200:
        raise ValueError("WAZUH_INDEXER_URL must use port 19200")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("WAZUH_INDEXER_URL must be an HTTPS origin without path or query")
