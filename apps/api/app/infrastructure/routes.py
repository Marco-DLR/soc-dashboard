from collections.abc import Generator
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, Response
from sqlalchemy.orm import Session

from app.config import settings
from app.db import SessionLocal, get_db
from app.human_auth import digest, require_roles
from app.infrastructure.schemas import (
    InfrastructureSummary, IntegrationsResponse, SentinelAgentPage, ServerDetail,
    ServerPage, WazuhAgentRecord, WazuhAgentsResponse,
)
from app.infrastructure.service import InfrastructureService
from app.integrations.wazuh.exceptions import WazuhError, WazuhConfigurationError
from app.integrations.wazuh.service import WazuhService, build_wazuh_service
from app.models import AuthAuditEvent, User, utcnow


router = APIRouter(prefix="/api/v1/infrastructure", tags=["infrastructure"])
_READ = require_roles("viewer", "responder", "admin")
_NO_CACHE = {"Cache-Control": "no-store"}


def get_infrastructure_service() -> InfrastructureService:
    return InfrastructureService()


def get_wazuh_service() -> Generator[WazuhService | None, None, None]:
    if not (settings.wazuh_api_url and settings.wazuh_api_username and settings.wazuh_api_password):
        yield None
        return
    try:
        service = build_wazuh_service(settings, SessionLocal)
    except (WazuhConfigurationError, ValueError):
        yield None
        return
    try:
        yield service
    finally:
        service.client.close()


def _audit_read(db: Session, user: User, request: Request, action: str, outcome: str = "success") -> None:
    db.add(AuthAuditEvent(
        user_id=user.id, action=action, outcome=outcome,
        username_hash=digest(user.username),
        source_hash=digest(request.client.host if request.client else "unknown"),
        occurred_at=utcnow(),
    ))
    db.commit()


@router.get("/summary", response_model=InfrastructureSummary)
def infrastructure_summary(request: Request, response: Response, db: Session = Depends(get_db),
                           user: User = Depends(_READ),
                           service: InfrastructureService = Depends(get_infrastructure_service)):
    response.headers.update(_NO_CACHE)
    result = service.summary(db)
    _audit_read(db, user, request, "infra_summary_read")
    return result


@router.get("/servers", response_model=ServerPage)
def list_servers(request: Request, response: Response, offset: int = Query(default=0, ge=0, le=1_000_000),
                 limit: int = Query(default=50, ge=1, le=100), search: str | None = Query(default=None, max_length=100),
                 environment: str | None = Query(default=None, min_length=1, max_length=40),
                 state: Literal["pending", "unknown"] | None = None,
                 sort_by: Literal["name", "hostname", "created_at", "id"] = "name",
                 sort_order: Literal["asc", "desc"] = "asc",
                 db: Session = Depends(get_db), user: User = Depends(_READ),
                 service: InfrastructureService = Depends(get_infrastructure_service)):
    response.headers.update(_NO_CACHE)
    result = service.servers(db, offset=offset, limit=limit, search=search, environment=environment,
                             state=state, sort_by=sort_by, sort_order=sort_order)
    _audit_read(db, user, request, "infra_servers_read")
    return result


@router.get("/servers/{server_id}", response_model=ServerDetail)
def get_server(request: Request, response: Response, server_id: int = Path(ge=1),
               db: Session = Depends(get_db), user: User = Depends(_READ),
               service: InfrastructureService = Depends(get_infrastructure_service)):
    response.headers.update(_NO_CACHE)
    server = service.server_detail(db, server_id)
    if server is None:
        raise HTTPException(status_code=404, detail="Server not found")
    _audit_read(db, user, request, "infra_server_detail_read")
    return server


@router.get("/agents/sentinel", response_model=SentinelAgentPage)
def list_sentinel_agents(request: Request, response: Response, offset: int = Query(default=0, ge=0, le=1_000_000),
                         limit: int = Query(default=50, ge=1, le=100),
                         search: str | None = Query(default=None, max_length=100),
                         server_id: int | None = Query(default=None, ge=1),
                         state: Literal["pending", "unknown", "revoked"] | None = None,
                         db: Session = Depends(get_db), user: User = Depends(_READ),
                         service: InfrastructureService = Depends(get_infrastructure_service)):
    response.headers.update(_NO_CACHE)
    result = service.sentinel_agents(db, offset=offset, limit=limit, search=search, server_id=server_id, state=state)
    _audit_read(db, user, request, "infra_sentinel_agents_read")
    return result


@router.get("/agents/wazuh", response_model=WazuhAgentsResponse)
def list_wazuh_agents(request: Request, response: Response, offset: int = Query(default=0, ge=0, le=1_000_000),
                      limit: int = Query(default=50, ge=1, le=100),
                      status: Literal["active", "disconnected", "pending", "never_connected"] | None = None,
                      search: str | None = Query(default=None, max_length=100),
                      db: Session = Depends(get_db), user: User = Depends(_READ),
                      wazuh: WazuhService | None = Depends(get_wazuh_service)):
    response.headers.update(_NO_CACHE)
    if wazuh is None:
        _audit_read(db, user, request, "infra_wazuh_agents_read", "failure")
        raise HTTPException(status_code=503, detail="Wazuh API is not configured")
    try:
        page = wazuh.agents(offset=offset, limit=limit, status=status, search=search)
        active_count = wazuh.agents(offset=0, limit=1, status="active").total
        disconnected_count = wazuh.agents(offset=0, limit=1, status="disconnected").total
        manager_status = _manager_daemons(wazuh.manager_status())
        version_data = wazuh.version()
        stored = wazuh.state()
    except WazuhError:
        _audit_read(db, user, request, "infra_wazuh_agents_read", "failure")
        raise HTTPException(status_code=503, detail="Wazuh API is unavailable or returned an invalid response") from None
    except ValueError:
        _audit_read(db, user, request, "infra_wazuh_agents_read", "failure")
        raise HTTPException(status_code=422, detail="Invalid Wazuh agent query") from None
    _audit_read(db, user, request, "infra_wazuh_agents_read")
    return WazuhAgentsResponse(
        total=page.total, offset=page.offset, limit=page.limit,
        items=[normalized for raw in page.items if (normalized := _wazuh_agent(raw)) is not None],
        api_status="available", manager_state=_manager_state(manager_status), manager_status=manager_status,
        manager_version=_nested_text(version_data, "manager", "version") or _nested_text(version_data, "api", "api_version"),
        manager_hostname=_nested_text(version_data, "manager", "hostname"),
        active_count=active_count, disconnected_count=disconnected_count,
        integration_state=stored.status, last_sync_at=stored.last_sync_at,
    )


@router.get("/integrations", response_model=IntegrationsResponse)
def list_integrations(request: Request, response: Response, db: Session = Depends(get_db), user: User = Depends(_READ),
                      service: InfrastructureService = Depends(get_infrastructure_service)):
    response.headers.update(_NO_CACHE)
    result = service.integrations(db)
    _audit_read(db, user, request, "infra_integrations_read")
    return result


def _wazuh_agent(value: dict) -> WazuhAgentRecord | None:
    agent_id = value.get("id")
    if not isinstance(agent_id, (str, int)) or not str(agent_id):
        return None
    groups = value.get("group", value.get("groups", []))
    if isinstance(groups, str):
        groups = [groups]
    if not isinstance(groups, list):
        groups = []
    return WazuhAgentRecord(
        id=str(agent_id), name=_text(value.get("name")), status=_text(value.get("status")),
        version=_text(value.get("version")), last_keep_alive=_text(value.get("lastKeepAlive")),
        groups=[str(group) for group in groups if isinstance(group, (str, int))],
        sentinel_server_id=None, association_status="unassociated",
    )


def _manager_daemons(items: list[dict]) -> dict[str, str]:
    result: dict[str, str] = {}
    for item in items:
        if not isinstance(item, dict):
            continue
        for name, state in item.items():
            if isinstance(name, str) and isinstance(state, str):
                result[name] = state
    return result


def _manager_state(daemons: dict[str, str]) -> str:
    states = [value.strip().lower() for value in daemons.values()]
    if not states:
        return "unknown"
    return "running" if all(state == "running" for state in states) else "degraded"


def _nested_text(value: dict, *keys: str) -> str | None:
    current = value
    for key in keys:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return _text(current)


def _text(value) -> str | None:
    return value if isinstance(value, str) and value else None
