from functools import lru_cache

from pydantic import SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def normalize_database_url(url: str) -> str:
    """Pin Railway and local PostgreSQL URLs to the psycopg 3 dialect."""
    if url.startswith("postgres://"):
        return "postgresql+psycopg://" + url.removeprefix("postgres://")
    if url.startswith("postgresql://"):
        return "postgresql+psycopg://" + url.removeprefix("postgresql://")
    return url


class Settings(BaseSettings):
    app_name: str = "TraceLens 2.0"
    app_env: str = "development"
    database_url: str = "postgresql+psycopg://tracelens:tracelens@127.0.0.1:55432/tracelens"
    cors_origins: str = "http://localhost:5173"
    auth_secret: str = "local-development-secret-change-before-deploy-32chars"
    access_token_minutes: int = 30
    groq_api_key: SecretStr | None = None
    groq_base_url: str = "https://api.groq.com/openai/v1"
    hindsight_api_key: SecretStr | None = None
    hindsight_base_url: str = "https://api.hindsight.ai"
    prometheus_url: str | None = None
    tempo_url: str | None = None
    loki_url: str | None = None
    grafana_url: str | None = None
    grafana_dashboard_uid: str | None = None
    telemetry_auth_token: SecretStr | None = None
    otlp_ingest_token: SecretStr | None = None
    telemetry_mode: str = "synthetic"
    otel_exporter_otlp_endpoint: str | None = None

    model_config = SettingsConfigDict(env_file=".env", extra="ignore", env_ignore_empty=True)

    @model_validator(mode="after")
    def require_production_secret(self) -> "Settings":
        if self.app_env == "production" and (
            len(self.auth_secret) < 32 or self.auth_secret.startswith("local-development")
        ):
            raise ValueError("AUTH_SECRET must be a unique secret of at least 32 characters in production")
        if self.app_env == "production" and self.telemetry_mode == "synthetic":
            raise ValueError("TELEMETRY_MODE must use providers in production")
        if self.telemetry_mode not in {"synthetic", "providers"}:
            raise ValueError("TELEMETRY_MODE must be synthetic or providers")
        return self

    @property
    def allowed_origins(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
