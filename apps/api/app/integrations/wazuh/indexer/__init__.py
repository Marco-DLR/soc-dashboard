"""Independent, read-only Wazuh Indexer/OpenSearch integration."""

from app.integrations.wazuh.indexer.client import WazuhIndexerClient
from app.integrations.wazuh.indexer.service import WazuhIndexerService

__all__ = ["WazuhIndexerClient", "WazuhIndexerService"]
