from fastapi import FastAPI
from fastapi.responses import JSONResponse
from sqlalchemy import create_engine, text
from app.db import Base, engine
from sqlalchemy.pool import NullPool
from app import models
from app.routes import router
from app.auth_routes import router as auth_router
from app.event_queries.routes import router as event_query_router
from app.infrastructure.routes import router as infrastructure_router
from app.administration.routes import router as administration_router
from app.middleware import RequestBodyLimitMiddleware
from app.config import settings
import clickhouse_connect

if settings.sentinel_migration_mode:
    raise RuntimeError("SENTINEL_MIGRATION_MODE is reserved for Alembic; FastAPI cannot start with the migrator identity")


def check_postgres() -> str:
    timeout = settings.healthcheck_timeout_seconds
    probe_engine = None
    try:
        probe_engine = create_engine(
            settings.database_url,
            poolclass=NullPool,
            connect_args={"connect_timeout": timeout,
                          "options": f"-c statement_timeout={timeout * 1000}"},
        )
        with probe_engine.connect() as connection:
            connection.execute(text("SELECT 1 FROM servers LIMIT 0"))
        return "ok"
    except Exception:
        return "unavailable"
    finally:
        if probe_engine is not None:
            probe_engine.dispose()


def check_clickhouse() -> str:
    client = None
    try:
        timeout = settings.healthcheck_timeout_seconds
        client = clickhouse_connect.get_client(
            host=settings.clickhouse_host,
            port=settings.clickhouse_port,
            username=settings.sentinel_clickhouse_user,
            password=settings.sentinel_clickhouse_password,
            database=settings.clickhouse_database,
            connect_timeout=timeout,
            send_receive_timeout=timeout,
            query_retries=0,
        )
        client.query("SELECT 1 FROM security_events LIMIT 0",
                     settings={"max_execution_time": timeout})
        return "ok"
    except Exception:
        return "unavailable"
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass

app = FastAPI(title="Sentinel Security API", version="0.1.0")
app.add_middleware(RequestBodyLimitMiddleware, max_bytes=settings.max_request_body_bytes)
app.include_router(router)
app.include_router(auth_router)
app.include_router(event_query_router)
app.include_router(infrastructure_router)
app.include_router(administration_router)

@app.on_event("startup")
def startup():
    if settings.auto_create_schema:
        if settings.app_env != "development":
            raise RuntimeError("AUTO_CREATE_SCHEMA is allowed only when APP_ENV=development")
        Base.metadata.create_all(bind=engine)


@app.get("/health/live")
def health_live():
    return {"status": "alive", "service": "sentinel-api", "version": "0.1.0"}


@app.get("/health/ready")
@app.get("/health", include_in_schema=False)
def health_ready():
    checks = {"postgres": check_postgres(), "clickhouse": check_clickhouse()}
    ready = all(status == "ok" for status in checks.values())
    return JSONResponse(
        status_code=200 if ready else 503,
        content={"status": "ready" if ready else "not_ready", "dependencies": checks},
    )
