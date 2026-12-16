"""Central configuration. Every value comes from the environment (or .env) so
no secret is ever hard-coded; dev defaults are refused in production."""
from functools import lru_cache

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

DEV_JWT_SECRET = "dev-only-change-me-dev-only-change-me-0123456789"
DEV_FERNET_KEY = "ZGV2LW9ubHktZmVybmV0LWtleS0zMi1ieXRlcy0hIT0="  # base64 of 32 bytes


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_prefix="SENTINELX_", extra="ignore")

    env: str = Field(default="development", pattern="^(development|test|staging|production)$")
    database_url: str = "postgresql+psycopg://sentinelx:sentinelx@localhost:5432/sentinelx"
    redis_url: str = "redis://localhost:6379/0"

    # Event bus: "inline" runs every pipeline stage in-process (dev/tests, single node);
    # "kafka" publishes to topics and stages run in the worker processes.
    bus: str = Field(default="inline", pattern="^(inline|kafka)$")
    kafka_bootstrap: str = "localhost:9092"

    # Search: Postgres is the system of record; OpenSearch mirrors events for scale search.
    opensearch_enabled: bool = False
    opensearch_url: str = "http://localhost:9200"

    # Auth
    jwt_secret: str = DEV_JWT_SECRET
    jwt_issuer: str = "sentinelx"
    access_token_minutes: int = 15
    refresh_token_days: int = 7
    fernet_key: str = DEV_FERNET_KEY
    allow_registration: bool = True           # bootstrap registration of a new organization
    max_failed_logins: int = 5
    lockout_minutes: int = 15

    # HTTP
    cors_origins: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173"]
    rate_limit_per_minute: int = 300
    login_rate_limit_per_minute: int = 10
    max_ingest_batch: int = 5000
    max_ingest_bytes: int = 5 * 1024 * 1024

    # ML
    model_dir: str = "./model_store"
    ml_inference_url: str | None = None       # set -> call remote ML service over HTTP
    mlflow_tracking_uri: str | None = None
    metrics_port: int = 9101                  # worker Prometheus port

    # Notifications
    smtp_host: str | None = None
    smtp_port: int = 587
    smtp_user: str | None = None
    smtp_password: str | None = None
    smtp_from: str = "sentinelx@localhost"
    public_url: str = "http://localhost:5173"

    # Retention (days)
    raw_event_retention_days: int = 30
    evidence_retention_days: int = 365
    audit_log_retention_days: int = 730

    @model_validator(mode="after")
    def _refuse_dev_secrets_in_prod(self):
        if self.env == "production":
            if self.jwt_secret == DEV_JWT_SECRET or self.fernet_key == DEV_FERNET_KEY:
                raise ValueError("Set SENTINELX_JWT_SECRET and SENTINELX_FERNET_KEY in production")
            if len(self.jwt_secret) < 32:
                raise ValueError("SENTINELX_JWT_SECRET must be at least 32 characters")
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
