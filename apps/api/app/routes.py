from datetime import datetime, timezone
import json
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.routing import APIRoute
from sqlalchemy.orm import Session
from app.db import get_db
from app.models import Agent, AgentStatus, Server
from app.auth import get_current_agent
from app.schemas import EventBatch, HeartbeatIn, InventoryIn, CollectorStatusIn
from app.config import settings
from app.clickhouse import insert_events

class EventLimitsRoute(APIRoute):
    def get_route_handler(self):
        original_handler = super().get_route_handler()

        async def bounded_handler(request: Request):
            if request.method == "POST" and request.url.path == "/api/v1/agents/events":
                raw = await request.body()
                try:
                    body = json.loads(raw)
                except (UnicodeDecodeError, json.JSONDecodeError):
                    body = None
                if isinstance(body, dict) and isinstance(body.get("events"), list):
                    events = body["events"]
                    if len(events) > settings.max_batch_size:
                        raise HTTPException(status_code=413, detail="Batch too large")
                    for event in events:
                        if isinstance(event, dict) and "payload" in event:
                            payload = json.dumps(event["payload"], ensure_ascii=False,
                                                  separators=(",", ":")).encode("utf-8")
                            if len(payload) > settings.max_event_payload_bytes:
                                raise HTTPException(status_code=413, detail="Event payload too large")
            return await original_handler(request)

        return bounded_handler


router = APIRouter(prefix="/api/v1", route_class=EventLimitsRoute)

@router.post("/agents/heartbeat")
def heartbeat(data: HeartbeatIn, agent: Agent = Depends(get_current_agent), db: Session = Depends(get_db)):
    agent.last_seen_at = datetime.now(timezone.utc)
    agent.version = data.version
    db.commit()
    return {"status": "ok", "agent_id": agent.public_id, "received_at": agent.last_seen_at}

@router.post("/agents/inventory")
def inventory(data: InventoryIn, agent: Agent = Depends(get_current_agent), db: Session = Depends(get_db)):
    server = db.get(Server, agent.server_id)
    server.hostname = data.hostname
    server.operating_system = data.operating_system
    server.architecture = data.architecture
    db.commit()
    return {"status": "ok"}

@router.post("/agents/status")
def collector_status(data: CollectorStatusIn, agent: Agent = Depends(get_current_agent), db: Session = Depends(get_db)):
    now = datetime.now(timezone.utc)
    for item in data.collectors:
        name = str(item.get("name", "unknown"))[:80]
        row = db.query(AgentStatus).filter_by(agent_id=agent.id, collector=name).first()
        if row is None:
            row = AgentStatus(agent_id=agent.id, collector=name, status="unknown")
            db.add(row)
        row.status = str(item.get("status", "unknown"))[:30]
        row.details = item.get("details", {})
        row.updated_at = now
    db.commit()
    return {"status": "ok", "collectors": len(data.collectors)}

@router.post("/agents/events")
def ingest_events(data: EventBatch, agent: Agent = Depends(get_current_agent)):
    if len(data.events) > settings.max_batch_size:
        raise HTTPException(status_code=413, detail="Batch too large")
    try:
        count = insert_events(agent.public_id, agent.server_id,
                              [e.model_dump(mode="python") for e in data.events])
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Event storage unavailable") from exc
    return {"status": "accepted", "accepted": count}
