import hashlib
import secrets
from fastapi import Header, HTTPException, Depends
from sqlalchemy.orm import Session
from app.db import get_db
from app.models import Agent

def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()

def generate_token() -> str:
    return secrets.token_urlsafe(48)

def get_current_agent(
    x_agent_id: str = Header(..., alias="X-Agent-ID"),
    x_agent_token: str = Header(..., alias="X-Agent-Token"),
    db: Session = Depends(get_db),
) -> Agent:
    agent = db.query(Agent).filter(Agent.public_id == x_agent_id).first()
    if not agent or agent.revoked_at is not None:
        raise HTTPException(status_code=401, detail="Invalid agent credentials")
    if not secrets.compare_digest(agent.token_hash, hash_token(x_agent_token)):
        raise HTTPException(status_code=401, detail="Invalid agent credentials")
    return agent
