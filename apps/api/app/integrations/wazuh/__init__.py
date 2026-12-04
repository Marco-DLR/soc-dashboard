"""Read-only client and service for the Wazuh server API."""

from app.integrations.wazuh.client import WazuhClient
from app.integrations.wazuh.service import WazuhService, build_wazuh_service

__all__ = ["WazuhClient", "WazuhService", "build_wazuh_service"]
