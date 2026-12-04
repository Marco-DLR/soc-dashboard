from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field, model_validator
from sqlalchemy.engine import URL, make_url
from typing import Literal
import re
from app.indexer_endpoint_validation import validate_indexer_endpoint, validate_wazuh_api_endpoint
from app.tls_validation import is_absolute_unix_socket_path


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", hide_input_in_errors=True)
    app_env: Literal["development", "test", "production"] = "production"
    auto_create_schema: bool = False
    # Production runtime connections use only the SENTINEL_DB_* identity.
    # The optional value remains for local/test compatibility and is checked if supplied.
    database_url: str | None = Field(default=None, repr=False)
    sentinel_db_user: str | None = None
    sentinel_db_password: str | None = Field(default=None, repr=False)
    sentinel_db_name: str | None = None
    sentinel_migration_mode: bool = False
    sentinel_migrator_user: str | None = None
    sentinel_migrator_password: str | None = Field(default=None, repr=False)
    postgres_host: str = "localhost"
    postgres_port: int = Field(default=5432, ge=1, le=65535)
    clickhouse_host: str = "localhost"
    clickhouse_port: int = 8123
    sentinel_clickhouse_user: str | None = None
    sentinel_clickhouse_password: str | None = Field(default=None, repr=False)
    clickhouse_user: str | None = None  # optional comparison only; bootstrap is intentionally never provided to API
    clickhouse_database: str = "sentinel"
    max_batch_size: int = Field(default=1000, ge=1, le=10000)
    max_request_body_bytes: int = Field(default=8 * 1024 * 1024, ge=1024, le=64 * 1024 * 1024)
    max_event_payload_bytes: int = Field(default=1024 * 1024, ge=1, le=64 * 1024 * 1024)
    healthcheck_timeout_seconds: int = Field(default=3, ge=1, le=10)
    wazuh_api_url: str | None = None
    wazuh_api_socket_path: str | None = None
    wazuh_api_username: str | None = None
    wazuh_api_password: str | None = Field(default=None, repr=False)
    wazuh_api_ca_bundle: str | None = None
    wazuh_api_timeout_seconds: float = Field(default=10.0, gt=0, le=120)
    wazuh_indexer_url: str | None = None
    wazuh_indexer_socket_path: str | None = None
    wazuh_indexer_username: str | None = None
    wazuh_indexer_password: str | None = Field(default=None, repr=False)
    wazuh_indexer_ca_bundle: str | None = None
    wazuh_indexer_timeout_seconds: float = Field(default=10.0, gt=0, le=120)
    wazuh_indexer_max_range_days: int = Field(default=31, ge=1, le=365)
    wazuh_sync_initial_history_days: int = Field(default=1, ge=1, le=31)
    wazuh_sync_overlap_seconds: int = Field(default=300, ge=0, le=86400)
    wazuh_sync_page_size: int = Field(default=250, ge=1, le=500)
    wazuh_sync_max_retries: int = Field(default=2, ge=0, le=5)
    wazuh_sync_clickhouse_timeout_seconds: float = Field(default=30.0, gt=0, le=120)
    event_query_max_range_days: int = Field(default=31, ge=1, le=365)
    event_query_timeout_seconds: float = Field(default=10.0, gt=0, le=60)
    event_query_default_page_size: int = Field(default=50, ge=1, le=500)
    event_query_max_page_size: int = Field(default=200, ge=1, le=500)
    auth_session_lifetime_minutes: int = Field(default=480, ge=5, le=1440)
    auth_login_window_minutes: int = Field(default=15, ge=1, le=60)
    auth_login_max_attempts: int = Field(default=5, ge=1, le=20)
    auth_rate_limit_retention_hours: int = Field(default=24, ge=1, le=168)

    @model_validator(mode="after")
    def validate_database_credentials(self):
        if self.app_env == "production":
            db_user = self.sentinel_migrator_user if self.sentinel_migration_mode else self.sentinel_db_user
            db_password = self.sentinel_migrator_password if self.sentinel_migration_mode else self.sentinel_db_password
            required = {
                "SENTINEL_MIGRATOR_USER" if self.sentinel_migration_mode else "SENTINEL_DB_USER": db_user,
                "SENTINEL_MIGRATOR_PASSWORD" if self.sentinel_migration_mode else "SENTINEL_DB_PASSWORD": db_password,
                "SENTINEL_DB_NAME": self.sentinel_db_name,
            }
            missing = [name for name, value in required.items()
                       if value is None or not value.strip()]
            if missing:
                raise ValueError("Missing required production setting(s): " + ", ".join(missing))
            if db_password.strip().lower() in {
                "sentinel", "postgres", "password", "changeme", "admin",
            } or db_password.strip().upper().startswith("REPLACE_"):
                raise ValueError("Database password must be a unique non-placeholder secret")
            if len(db_password) < 32:
                raise ValueError("Database password must contain at least 32 characters")
            if not self.postgres_host.strip():
                raise ValueError("POSTGRES_HOST must not be empty")

            clickhouse_required = {} if self.sentinel_migration_mode else {
                "SENTINEL_CLICKHOUSE_USER": self.sentinel_clickhouse_user,
                "SENTINEL_CLICKHOUSE_PASSWORD": self.sentinel_clickhouse_password,
            }
            missing = [name for name, value in clickhouse_required.items()
                       if value is None or not value.strip()]
            if missing:
                raise ValueError("Missing required production setting(s): " + ", ".join(missing))
            if not self.sentinel_migration_mode and self.sentinel_clickhouse_user.strip().lower() in {"default", self.clickhouse_user.strip().lower() if self.clickhouse_user else ""}:
                raise ValueError("SENTINEL_CLICKHOUSE_USER must be distinct from bootstrap and default accounts")
            if not self.sentinel_migration_mode and (self.sentinel_clickhouse_password.strip().lower() in {
                    "default", "sentinel", "postgres", "password", "changeme", "admin",
                } or self.sentinel_clickhouse_password.strip().upper().startswith("REPLACE_")):
                raise ValueError("SENTINEL_CLICKHOUSE_PASSWORD must be a unique non-placeholder secret")
            if not self.sentinel_migration_mode and not re.fullmatch(
                r"[A-Za-z0-9_-]{32,128}", self.sentinel_clickhouse_password,
            ):
                raise ValueError("SENTINEL_CLICKHOUSE_PASSWORD must be 32-128 URL-safe characters")

            built_url = URL.create(
                "postgresql+psycopg",
                username=db_user,
                password=db_password,
                host=self.postgres_host,
                port=self.postgres_port,
                database=self.sentinel_db_name,
            )
            if self.database_url is not None:
                try:
                    supplied_url = make_url(self.database_url)
                    if (
                        supplied_url.drivername != "postgresql+psycopg"
                        or supplied_url.username != db_user
                        or supplied_url.password != db_password
                        or supplied_url.host != self.postgres_host
                        or supplied_url.port != self.postgres_port
                        or supplied_url.database != self.sentinel_db_name
                        or bool(supplied_url.query)
                    ):
                        raise ValueError
                except Exception:
                    raise ValueError("DATABASE_URL must match the selected Sentinel database identity") from None
            self.database_url = built_url.render_as_string(hide_password=False)
        else:
            if self.database_url is None:
                self.database_url = (
                    "sqlite://" if self.app_env == "test" else "sqlite:///./sentinel-local.db"
                )
            if self.sentinel_clickhouse_user is None:
                self.sentinel_clickhouse_user = "sentinel_test"
            if self.sentinel_clickhouse_password is None:
                self.sentinel_clickhouse_password = "sentinel-test-only"
        return self

    @model_validator(mode="after")
    def validate_ingestion_limits(self):
        if self.max_event_payload_bytes > self.max_request_body_bytes:
            raise ValueError("MAX_EVENT_PAYLOAD_BYTES cannot exceed MAX_REQUEST_BODY_BYTES")
        return self

    @model_validator(mode="after")
    def validate_wazuh_sync_limits(self):
        if self.wazuh_sync_initial_history_days > self.wazuh_indexer_max_range_days:
            raise ValueError("WAZUH_SYNC_INITIAL_HISTORY_DAYS cannot exceed WAZUH_INDEXER_MAX_RANGE_DAYS")
        return self

    @model_validator(mode="after")
    def validate_wazuh_indexer_endpoint(self):
        if self.wazuh_indexer_url:
            validate_indexer_endpoint(self.wazuh_indexer_url)
            if not is_absolute_unix_socket_path(self.wazuh_indexer_socket_path):
                raise ValueError("WAZUH_INDEXER_SOCKET_PATH is required for the local Indexer relay")
        if self.wazuh_api_url:
            validate_wazuh_api_endpoint(self.wazuh_api_url)
            if not is_absolute_unix_socket_path(self.wazuh_api_socket_path):
                raise ValueError("WAZUH_API_SOCKET_PATH is required for the local Manager API relay")
        return self

    @model_validator(mode="after")
    def validate_event_query_limits(self):
        if self.event_query_default_page_size > self.event_query_max_page_size:
            raise ValueError("EVENT_QUERY_DEFAULT_PAGE_SIZE cannot exceed EVENT_QUERY_MAX_PAGE_SIZE")
        return self

settings = Settings()
