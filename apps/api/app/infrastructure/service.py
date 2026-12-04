from sqlalchemy import exists, func
from sqlalchemy.orm import Session

from app.config import settings
from app.models import Agent, AgentStatus, Server, WazuhIntegrationState, WazuhSyncState
from app.infrastructure.schemas import (
    CollectorState, InfrastructureSummary, IntegrationStatus, IntegrationsResponse,
    SentinelAgentPage, SentinelAgentRecord, ServerDetail, ServerListItem, ServerPage,
)


def sentinel_agent_state(agent: Agent) -> str:
    if agent.revoked_at is not None:
        return "revoked"
    return "pending" if agent.last_seen_at is None else "unknown"


def server_operational_state(server: Server, agents: list[Agent]) -> str:
    # Server.active is administrative enablement, not a runtime liveness signal.
    if not server.active:
        return "unknown"
    return "unknown" if any(a.revoked_at is None and a.last_seen_at is not None for a in agents) else "pending"


class InfrastructureService:
    """Read existing Sentinel inventory and operational state without guessing liveness."""

    def summary(self, db: Session) -> InfrastructureSummary:
        active_heartbeat = self._active_heartbeat_exists()
        total_servers = db.query(func.count(Server.id)).scalar() or 0
        enabled_servers = db.query(func.count(Server.id)).filter(Server.active.is_(True)).scalar() or 0
        disabled_servers = total_servers - enabled_servers
        pending_servers = db.query(func.count(Server.id)).filter(Server.active.is_(True), ~active_heartbeat).scalar() or 0
        unknown_servers = disabled_servers + (db.query(func.count(Server.id))
            .filter(Server.active.is_(True), active_heartbeat).scalar() or 0)
        total_agents = db.query(func.count(Agent.id)).scalar() or 0
        revoked_agents = db.query(func.count(Agent.id)).filter(Agent.revoked_at.is_not(None)).scalar() or 0
        pending_agents = db.query(func.count(Agent.id)).filter(Agent.revoked_at.is_(None), Agent.last_seen_at.is_(None)).scalar() or 0
        unknown_agents = db.query(func.count(Agent.id)).filter(Agent.revoked_at.is_(None), Agent.last_seen_at.is_not(None)).scalar() or 0
        # D1 does not persist agent snapshots. Counts remain null until an explicit live query is made.
        return InfrastructureSummary(
            servers_total=total_servers,
            servers_enabled=enabled_servers,
            servers_disabled=disabled_servers,
            servers_pending_heartbeat=pending_servers,
            servers_liveness_unknown=unknown_servers,
            sentinel_agents_total=total_agents,
            sentinel_agents_pending_heartbeat=pending_agents,
            sentinel_agents_liveness_unknown=unknown_agents,
            sentinel_agents_revoked=revoked_agents,
            wazuh_agents_total=None, wazuh_agents_active=None, wazuh_agents_disconnected=None,
            operational_state_note=("No existe un umbral de heartbeat configurado: un heartbeat previo se presenta "
                                    "como unknown, no como online u offline. Los servidores deshabilitados no se "
                                    "cuentan como offline."),
        )

    def servers(self, db: Session, *, offset: int, limit: int, search: str | None,
                environment: str | None, state: str | None, sort_by: str = "name",
                sort_order: str = "asc") -> ServerPage:
        query = db.query(Server)
        if search:
            pattern = f"%{search}%"
            query = query.filter((Server.name.ilike(pattern)) | (Server.hostname.ilike(pattern)))
        if environment:
            query = query.filter(Server.environment == environment)
        if state == "pending":
            recent_heartbeat = exists().where(
                Agent.server_id == Server.id,
                Agent.revoked_at.is_(None),
                Agent.last_seen_at.is_not(None),
            )
            query = query.filter(Server.active.is_(True), ~recent_heartbeat)
        elif state == "unknown":
            query = query.filter(
                Server.active.is_(False) |
                exists().where(Agent.server_id == Server.id, Agent.revoked_at.is_(None), Agent.last_seen_at.is_not(None))
            )
        total = query.count()
        column = getattr(Server, sort_by)
        ordering = column.desc() if sort_order == "desc" else column.asc()
        servers = query.order_by(ordering, Server.id.asc()).offset(offset).limit(limit).all()
        agent_rows = db.query(Agent).filter(Agent.server_id.in_([server.id for server in servers])).all() if servers else []
        agents_by_server: dict[int, list[Agent]] = {}
        for agent in agent_rows:
            agents_by_server.setdefault(agent.server_id, []).append(agent)
        return ServerPage(total=total, offset=offset, limit=limit,
                          items=[self._server_item(db, server, agents_by_server.get(server.id, [])) for server in servers])

    def server_detail(self, db: Session, server_id: int) -> ServerDetail | None:
        server = db.get(Server, server_id)
        if server is None:
            return None
        agents = db.query(Agent).filter_by(server_id=server.id).order_by(Agent.public_id).all()
        collector_rows = self._collector_rows(db, [agent.id for agent in agents])
        return ServerDetail(
            **self._server_item(db, server, agents).model_dump(),
            sentinel_agents=[self._agent_record(db, agent, server, collector_rows.get(agent.id, [])) for agent in agents],
            cpu_percent=None, memory_bytes=None, disk_bytes=None, uptime_seconds=None,
        )

    def sentinel_agents(self, db: Session, *, offset: int, limit: int, search: str | None,
                        server_id: int | None, state: str | None) -> SentinelAgentPage:
        query = db.query(Agent, Server).join(Server, Server.id == Agent.server_id)
        if search:
            pattern = f"%{search}%"
            query = query.filter((Agent.public_id.ilike(pattern)) | (Server.name.ilike(pattern)) |
                                 (Server.hostname.ilike(pattern)))
        if server_id is not None:
            query = query.filter(Agent.server_id == server_id)
        if state == "revoked":
            query = query.filter(Agent.revoked_at.is_not(None))
        elif state == "pending":
            query = query.filter(Agent.revoked_at.is_(None), Agent.last_seen_at.is_(None))
        elif state == "unknown":
            query = query.filter(Agent.revoked_at.is_(None), Agent.last_seen_at.is_not(None))
        total = query.count()
        pairs = query.order_by(Server.name.asc(), Agent.public_id.asc()).offset(offset).limit(limit).all()
        collector_rows = self._collector_rows(db, [agent.id for agent, _server in pairs])
        return SentinelAgentPage(total=total, offset=offset, limit=limit,
                                 items=[self._agent_record(db, agent, server, collector_rows.get(agent.id, []))
                                        for agent, server in pairs])

    def integrations(self, db: Session) -> IntegrationsResponse:
        wazuh_state = db.get(WazuhIntegrationState, 1)
        sync_state = db.query(WazuhSyncState).filter_by(source="wazuh_indexer").order_by(
            WazuhSyncState.updated_at.desc(), WazuhSyncState.id.desc()).first()
        agent_total = db.query(func.count(Agent.id)).scalar() or 0
        latest_heartbeat = db.query(func.max(Agent.last_seen_at)).filter(Agent.revoked_at.is_(None)).scalar()
        configured = bool(settings.wazuh_api_url and settings.wazuh_api_username and settings.wazuh_api_password)
        if not configured:
            wazuh_status, wazuh_message = "not_configured", "Wazuh API no está configurada en este entorno."
        elif wazuh_state is None:
            wazuh_status, wazuh_message = "unknown", "Configurada; todavía no hay un estado verificado almacenado."
        else:
            wazuh_status = wazuh_state.status if wazuh_state.status in {"available", "unavailable"} else "unknown"
            wazuh_message = "Último resultado de la API Wazuh registrado en PostgreSQL; no garantiza el estado actual del Manager."
        items = [
            IntegrationStatus(
                name="Wazuh", status=wazuh_status, configured=configured,
                source="PostgreSQL · WazuhIntegrationState" if wazuh_state else None,
                updated_at=wazuh_state.updated_at if wazuh_state else None,
                last_sync_at=sync_state.last_success_at if sync_state else (wazuh_state.last_sync_at if wazuh_state else None),
                last_error_code=(sync_state.last_error_code if sync_state and sync_state.status == "failed"
                                 else wazuh_state.last_error_code if wazuh_state else None),
                sync_status=sync_state.status if sync_state else "unknown",
                sync_updated_at=sync_state.updated_at if sync_state else None,
                message=wazuh_message,
            ),
            IntegrationStatus(
                name="Sentinel Agent", status="unknown" if agent_total else "not_configured",
                configured=bool(agent_total), source="PostgreSQL · agents / last_seen_at",
                updated_at=latest_heartbeat,
                message=("Agentes registrados; el backend no define umbral para confirmar disponibilidad actual."
                         if agent_total else "No hay agentes Sentinel registrados."),
            ),
        ]
        for name in ("Prometheus", "Suricata", "CrowdSec"):
            items.append(IntegrationStatus(
                name=name, status="not_configured", configured=False, source=None,
                message=f"No existe configuración ni estado verificable de {name} en el backend actual.",
            ))
        return IntegrationsResponse(items=items)

    def _server_item(self, db: Session, server: Server, agents: list[Agent] | None = None) -> ServerListItem:
        agent_rows = agents if agents is not None else db.query(Agent).filter_by(server_id=server.id).all()
        valid_agents = [agent for agent in agent_rows if agent.revoked_at is None]
        last_heartbeat = max((agent.last_seen_at for agent in valid_agents if agent.last_seen_at), default=None)
        agent_state = ("revoked" if agent_rows and not valid_agents else
                       "pending" if not last_heartbeat else "unknown")
        return ServerListItem(
            id=server.id, name=server.name, hostname=server.hostname, environment=server.environment,
            operating_system=server.operating_system, architecture=server.architecture,
            ip_address=None, operating_system_version=None, enabled=server.active,
            created_at=server.created_at, operational_state=server_operational_state(server, agent_rows),
            last_heartbeat_at=last_heartbeat, sentinel_agent_count=len(agent_rows),
            sentinel_agent_state=agent_state,
        )

    def _agent_record(self, db: Session, agent: Agent, server: Server | None = None,
                      collector_rows: list[AgentStatus] | None = None) -> SentinelAgentRecord:
        server = server or db.get(Server, agent.server_id)
        collectors = collector_rows if collector_rows is not None else self._collector_rows(db, [agent.id]).get(agent.id, [])
        return SentinelAgentRecord(
            id=agent.id, public_id=agent.public_id, server_id=agent.server_id,
            server_name=server.name if server else None, hostname=server.hostname if server else None,
            version=agent.version, state=sentinel_agent_state(agent), last_heartbeat_at=agent.last_seen_at,
            last_successful_send_at=None, pending_queue_count=None, revoked_at=agent.revoked_at,
            created_at=agent.created_at,
            collectors=[CollectorState(collector=row.collector, status=row.status, updated_at=row.updated_at)
                        for row in collectors],
        )

    @staticmethod
    def _active_heartbeat_exists():
        return exists().where(
            Agent.server_id == Server.id,
            Agent.revoked_at.is_(None),
            Agent.last_seen_at.is_not(None),
        )

    @staticmethod
    def _collector_rows(db: Session, agent_ids: list[int]) -> dict[int, list[AgentStatus]]:
        if not agent_ids:
            return {}
        rows = (db.query(AgentStatus).filter(AgentStatus.agent_id.in_(agent_ids))
                .order_by(AgentStatus.agent_id, AgentStatus.collector).limit(len(agent_ids) * 50).all())
        grouped: dict[int, list[AgentStatus]] = {}
        for row in rows:
            grouped.setdefault(row.agent_id, []).append(row)
        return grouped
