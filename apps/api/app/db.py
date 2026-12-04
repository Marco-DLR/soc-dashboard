from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker
from app.config import settings

engine_options = {"pool_pre_ping": True}
if settings.database_url.startswith("postgresql"):
    engine_options["pool_timeout"] = settings.healthcheck_timeout_seconds
    engine_options["connect_args"] = {"connect_timeout": settings.healthcheck_timeout_seconds}
engine = create_engine(settings.database_url, **engine_options)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)

class Base(DeclarativeBase):
    pass

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
