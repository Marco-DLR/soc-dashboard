from fastapi import APIRouter, Depends, HTTPException, Path, Query, Response
from sqlalchemy.orm import Session

from app.db import get_db
from app.event_queries.schemas import (
    EventDetailQuery, EventFilters, EventPage, EventRecord, EventSearchQuery,
    EventSummary, ServerActivityResponse, TimelineQuery, TimelineResponse,
    TopNetworkResponse, TopQuery, TopRule,
)
from app.event_queries.service import ClickHouseEventQueryService, EventStoreUnavailable
from app.human_auth import require_roles
from app.models import Server, User


router = APIRouter(prefix="/api/v1/events", tags=["security events"])
_EVENT_READ = require_roles("viewer", "responder", "admin")


def get_event_query_service() -> ClickHouseEventQueryService:
    return ClickHouseEventQueryService()


@router.get("", response_model=EventPage)
def search_events(response: Response, query: EventSearchQuery = Depends(), db: Session = Depends(get_db),
                  _user: User = Depends(_EVENT_READ),
                  service: ClickHouseEventQueryService = Depends(get_event_query_service)):
    response.headers["Cache-Control"] = "no-store"
    try:
        page = service.search(query)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    except EventStoreUnavailable:
        raise HTTPException(status_code=503, detail="Event storage is unavailable") from None
    _enrich_records(db, page.items)
    return page


@router.get("/summary", response_model=EventSummary)
def event_summary(response: Response, query: EventFilters = Depends(), db: Session = Depends(get_db),
                  _user: User = Depends(_EVENT_READ),
                  service: ClickHouseEventQueryService = Depends(get_event_query_service)):
    response.headers["Cache-Control"] = "no-store"
    try:
        summary = service.summary(query)
    except EventStoreUnavailable:
        raise HTTPException(status_code=503, detail="Event storage is unavailable") from None
    _enrich_servers(db, summary.by_server)
    return summary


@router.get("/timeline", response_model=TimelineResponse)
def event_timeline(response: Response, query: TimelineQuery = Depends(), _user: User = Depends(_EVENT_READ),
                   service: ClickHouseEventQueryService = Depends(get_event_query_service)):
    response.headers["Cache-Control"] = "no-store"
    try:
        return service.timeline(query)
    except EventStoreUnavailable:
        raise HTTPException(status_code=503, detail="Event storage is unavailable") from None


@router.get("/top-rules", response_model=list[TopRule])
def top_rules(response: Response, query: TopQuery = Depends(), _user: User = Depends(_EVENT_READ),
              service: ClickHouseEventQueryService = Depends(get_event_query_service)):
    response.headers["Cache-Control"] = "no-store"
    try:
        return service.top_rules(query)
    except EventStoreUnavailable:
        raise HTTPException(status_code=503, detail="Event storage is unavailable") from None


@router.get("/top-ips", response_model=TopNetworkResponse)
def top_ips(response: Response, query: TopQuery = Depends(), _user: User = Depends(_EVENT_READ),
            service: ClickHouseEventQueryService = Depends(get_event_query_service)):
    response.headers["Cache-Control"] = "no-store"
    try:
        return service.top_network(query)
    except EventStoreUnavailable:
        raise HTTPException(status_code=503, detail="Event storage is unavailable") from None


@router.get("/by-server", response_model=ServerActivityResponse)
def events_by_server(response: Response, query: EventFilters = Depends(), limit: int = Query(default=100, ge=1, le=500),
                     db: Session = Depends(get_db), _user: User = Depends(_EVENT_READ),
                     service: ClickHouseEventQueryService = Depends(get_event_query_service)):
    response.headers["Cache-Control"] = "no-store"
    try:
        response = service.by_server(query, limit=limit)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    except EventStoreUnavailable:
        raise HTTPException(status_code=503, detail="Event storage is unavailable") from None
    _enrich_servers(db, response.items)
    return response


@router.get("/{event_id}", response_model=EventRecord)
def get_event(response: Response, event_id: str = Path(..., min_length=1, max_length=128),
              query: EventDetailQuery = Depends(), _user: User = Depends(_EVENT_READ),
              service: ClickHouseEventQueryService = Depends(get_event_query_service)):
    response.headers["Cache-Control"] = "no-store"
    try:
        event = service.get_event(event_id, query)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    except EventStoreUnavailable:
        raise HTTPException(status_code=503, detail="Event storage is unavailable") from None
    if event is None:
        raise HTTPException(status_code=404, detail="Event not found in the requested interval")
    return event


def _server_names(db: Session, server_ids: set[int]) -> dict[int, str]:
    if not server_ids:
        return {}
    rows = db.query(Server.id, Server.name).filter(Server.id.in_(server_ids)).all()
    return {int(server_id): name for server_id, name in rows}


def _enrich_records(db: Session, items: list[EventRecord]) -> None:
    names = _server_names(db, {item.server_id for item in items if item.server_id > 0})
    for item in items:
        item.server_name = names.get(item.server_id)


def _enrich_servers(db: Session, items) -> None:
    names = _server_names(db, {item.server_id for item in items if item.server_id > 0})
    for item in items:
        item.server_name = names.get(item.server_id)
