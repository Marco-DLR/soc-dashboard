import ipaddress
from urllib.parse import urlsplit


def validate_indexer_endpoint(url: str) -> None:
    """Require the local Indexer HTTPS identity used by its Unix-socket relay."""
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except (TypeError, ValueError):
        raise ValueError("WAZUH_INDEXER_URL is invalid") from None
    if parsed.scheme != "https":
        raise ValueError("WAZUH_INDEXER_URL must use HTTPS")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("WAZUH_INDEXER_URL must not contain embedded credentials")
    try:
        address = ipaddress.ip_address(parsed.hostname or "")
    except ValueError:
        raise ValueError("WAZUH_INDEXER_URL must use the local IP identity 127.0.0.1") from None
    if address != ipaddress.ip_address("127.0.0.1"):
        raise ValueError("WAZUH_INDEXER_URL must use the local IP identity 127.0.0.1")
    if port != 9200:
        raise ValueError("WAZUH_INDEXER_URL must use port 9200")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("WAZUH_INDEXER_URL must be an HTTPS origin without path or query")


def validate_wazuh_api_endpoint(url: str) -> None:
    """Require Wazuh API's localhost certificate identity through its UDS relay."""
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except (TypeError, ValueError):
        raise ValueError("WAZUH_API_URL is invalid") from None
    if parsed.scheme != "https":
        raise ValueError("WAZUH_API_URL must use HTTPS")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("WAZUH_API_URL must not contain embedded credentials")
    if parsed.hostname != "localhost" or parsed.netloc != "localhost:55000":
        raise ValueError("WAZUH_API_URL must use the local TLS identity https://localhost:55000")
    if port != 55000 or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("WAZUH_API_URL must be the local HTTPS origin on port 55000")
