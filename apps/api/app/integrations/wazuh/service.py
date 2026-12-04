from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import sessionmaker

from app.integrations.wazuh.client import WazuhClient
from app.integrations.wazuh.exceptions import WazuhUnsupportedFeature
from app.integrations.wazuh.schemas import WazuhPage, WazuhSyncState
from app.models import WazuhIntegrationState


class WazuhService:
    """Use-case layer: normalize selected Wazuh data and track sync health."""

    INVENTORY_TABLES = frozenset({
        "hardware", "hotfixes", "netaddr", "netiface", "netproto", "os",
        "packages", "ports", "processes", "services", "users", "groups",
    })

    def __init__(self, client: WazuhClient, session_factory: sessionmaker | None = None):
        self.client = client
        self.session_factory = session_factory

    def manager_status(self) -> list[dict[str, Any]]:
        return self._call(lambda: self.client.get("/manager/status").get("affected_items", []))

    def version(self) -> dict[str, Any]:
        def read_version():
            api_info = self.client.get("/")
            manager_info = self.client.get("/manager/info")
            if isinstance(manager_info.get("affected_items"), list):
                manager_info = _first(manager_info)
            return {"api": api_info, "manager": manager_info}
        return self._call(read_version)

    def agents(self, *, offset: int = 0, limit: int = 500,
               status: str | None = None, search: str | None = None) -> WazuhPage:
        _validate_pagination(offset, limit)
        params: dict[str, Any] = {"offset": offset, "limit": limit}
        if status:
            params["status"] = status
        if search:
            params["search"] = search
        data = self._call(lambda: self.client.get("/agents", params=params))
        return _page(data, offset, limit)

    def agent_status(self, agent_id: str) -> dict[str, Any]:
        _validate_agent_id(agent_id)
        data = self._call(lambda: self.client.get(
            "/agents", params={"agents_list": agent_id, "select": "id,name,status,lastKeepAlive"}
        ))
        return _first(data)

    def inventory(self, agent_id: str, table: str, *, offset: int = 0,
                  limit: int = 500, search: str | None = None) -> WazuhPage:
        _validate_agent_id(agent_id)
        _validate_pagination(offset, limit)
        if table not in self.INVENTORY_TABLES:
            raise ValueError("Unsupported Wazuh inventory table")
        params: dict[str, Any] = {"offset": offset, "limit": limit}
        if search:
            params["search"] = search
        data = self._call(lambda: self.client.get(f"/syscollector/{agent_id}/{table}", params=params))
        return _page(data, offset, limit)

    def vulnerabilities(self, *_args, **_kwargs) -> WazuhPage:
        raise WazuhUnsupportedFeature(
            "Wazuh 4.14 server API does not expose vulnerability listing; use the separate Indexer integration in a later phase"
        )

    def state(self) -> WazuhSyncState:
        if self.session_factory is None:
            return WazuhSyncState(status="unknown")
        with self.session_factory() as db:
            row = db.get(WazuhIntegrationState, 1)
            if row is None:
                return WazuhSyncState(status="unknown")
            return WazuhSyncState(
                status=row.status, wazuh_version=row.wazuh_version,
                last_sync_at=row.last_sync_at, last_error_code=row.last_error_code,
            )

    def _call(self, operation):
        try:
            value = operation()
        except Exception as exc:
            self._record("unavailable", error_code=type(exc).__name__[:50])
            raise
        manager = value.get("manager", {}) if isinstance(value, dict) else {}
        version = (manager.get("version") if isinstance(manager, dict) else None)
        if not version and isinstance(value, dict):
            version = value.get("api_version") or value.get("version")
        self._record("available", version=version)
        return value

    def _record(self, status: str, *, version: str | None = None,
                error_code: str | None = None) -> None:
        if self.session_factory is None:
            return
        with self.session_factory() as db:
            row = db.get(WazuhIntegrationState, 1)
            if row is None:
                row = WazuhIntegrationState(id=1)
                db.add(row)
            row.status = status
            row.updated_at = datetime.now(timezone.utc)
            row.last_error_code = error_code
            if version:
                row.wazuh_version = version
            if status == "available":
                row.last_sync_at = datetime.now(timezone.utc)
            db.commit()


def build_wazuh_service(settings, session_factory: sessionmaker) -> WazuhService:
    """Construct the integration from API-side environment settings only."""
    return WazuhService(WazuhClient.from_settings(settings), session_factory)


def _page(data: dict[str, Any], offset: int, limit: int) -> WazuhPage:
    items = data.get("affected_items", [])
    if not isinstance(items, list):
        items = []
    total = data.get("total_affected_items", len(items))
    return WazuhPage(items=items, total=total if isinstance(total, int) else len(items), offset=offset, limit=limit)


def _first(data: dict[str, Any]) -> dict[str, Any]:
    items = data.get("affected_items", [])
    return items[0] if isinstance(items, list) and items and isinstance(items[0], dict) else {}


def _validate_agent_id(agent_id: str) -> None:
    if len(agent_id) < 3 or not agent_id.isdigit():
        raise ValueError("Invalid Wazuh agent ID")


def _validate_pagination(offset: int, limit: int) -> None:
    if isinstance(offset, bool) or offset < 0 or isinstance(limit, bool) or not 1 <= limit <= 500:
        raise ValueError("Wazuh pagination must use offset >= 0 and limit between 1 and 500")
