"""Create an isolated local TraceLens tenant and secrets for the live OTel stack."""

from __future__ import annotations

import secrets
import string
import sys
from pathlib import Path

import httpx

from backend.config import get_settings

ROOT = Path(__file__).resolve().parents[1]
LOCAL = ROOT / ".local"
API_URL = "http://127.0.0.1:8000"
EMAIL = "observability-admin@example.com"
PASSWORD = secrets.token_urlsafe(24)
SLUG_SUFFIX = "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(8))
ORG_SLUG = f"observability-lab-{SLUG_SUFFIX}"
PROJECT_SLUG = "live-observability"
SERVICE_ID = "svc:orders-api"
ENVIRONMENT = "production"
REGION = "ap-south-1"


def _request(client: httpx.Client, method: str, path: str, **kwargs) -> httpx.Response:
    response = client.request(method, f"{API_URL}{path}", **kwargs)
    response.raise_for_status()
    return response


def update_optional_provider_credentials() -> None:
    settings = get_settings()
    env_file = LOCAL / "observability.env"
    existing = dict(line.split("=", 1) for line in env_file.read_text().splitlines()
                    if line and "=" in line)
    existing.update({
        "GROQ_API_KEY": settings.groq_api_key.get_secret_value() if settings.groq_api_key else "",
        "GROQ_BASE_URL": settings.groq_base_url,
        "HINDSIGHT_API_KEY": settings.hindsight_api_key.get_secret_value()
        if settings.hindsight_api_key else "",
        "HINDSIGHT_BASE_URL": settings.hindsight_base_url,
    })
    env_file.write_text("".join(f"{key}={value}\n" for key, value in existing.items()), encoding="utf-8")
    env_file.chmod(0o600)
    print(f"Groq configured={settings.groq_api_key is not None}; "
          f"Hindsight configured={settings.hindsight_api_key is not None} (values not displayed).")


def setup() -> None:
    settings = get_settings()
    LOCAL.mkdir(mode=0o700, parents=True, exist_ok=True)
    with httpx.Client(timeout=10) as client:
        _request(client, "POST", "/api/v1/auth/register", json={
            "organization_name": "TraceLens Live Observability Lab",
            "organization_slug": ORG_SLUG,
            "email": EMAIL,
            "password": PASSWORD,
        })
        token = _request(client, "POST", "/api/v1/auth/login", json={
            "organization_slug": ORG_SLUG, "email": EMAIL, "password": PASSWORD,
        }).json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        organization = _request(client, "GET", "/api/v1/organizations/me", headers=headers).json()
        project = _request(client, "POST", "/api/v1/projects", headers=headers, json={
            "name": "Live Observability", "slug": PROJECT_SLUG,
        }).json()
        component = _request(client, "POST", "/api/v1/components", headers=headers, json={
            "project_id": project["id"], "external_id": SERVICE_ID, "name": "orders-api",
            "kind": "service", "environment": ENVIRONMENT, "region": REGION,
        }).json()
        ingest = _request(client, "POST", "/api/v1/alert-ingest-keys", headers=headers, json={
            "project_id": project["id"], "name": "alertmanager-live-lab",
        }).json()

    otlp_token = secrets.token_urlsafe(40)
    grafana_password = secrets.token_urlsafe(20)
    values = {
        "APP_ENV": "development",
        "APP_NAME": "TraceLens 2.0 Observability Lab",
        "DATABASE_URL": "postgresql+psycopg://tracelens:tracelens@127.0.0.1:55432/tracelens",
        "LIVE_DATABASE_URL_INTERNAL": "postgresql+psycopg://tracelens:tracelens@postgres:5432/tracelens",
        "AUTH_SECRET": secrets.token_urlsafe(48),
        "CORS_ORIGINS": "http://localhost:5174",
        "TELEMETRY_MODE": "providers",
        "PROMETHEUS_URL": "http://127.0.0.1:9090",
        "TEMPO_URL": "http://127.0.0.1:3200",
        "LOKI_URL": "http://127.0.0.1:3100",
        "GRAFANA_URL": "http://127.0.0.1:3000",
        "GRAFANA_DASHBOARD_UID": "tracelens-live",
        "OTLP_INGEST_TOKEN": otlp_token,
        "OTEL_EXPORTER_OTLP_ENDPOINT": "",
        "GROQ_API_KEY": settings.groq_api_key.get_secret_value() if settings.groq_api_key else "",
        "GROQ_BASE_URL": settings.groq_base_url,
        "HINDSIGHT_API_KEY": settings.hindsight_api_key.get_secret_value() if settings.hindsight_api_key else "",
        "HINDSIGHT_BASE_URL": settings.hindsight_base_url,
        "TRACE_LENS_ORGANIZATION_ID": organization["id"],
        "TRACE_LENS_PROJECT_ID": project["id"],
        "TRACE_LENS_COMPONENT_ID": component["id"],
        "TRACE_LENS_SERVICE_NAME": SERVICE_ID,
        "TRACE_LENS_ENVIRONMENT": ENVIRONMENT,
        "TRACE_LENS_REGION": REGION,
        "TRACE_LENS_OTLP_ENDPOINT": "http://otel-collector:4318",
        "TRACELENS_INGEST_ENDPOINT": "http://host.docker.internal:8001/api/v1/otlp",
        "TRACELENS_OTLP_TOKEN": otlp_token,
        "TRACELENS_ALERTMANAGER_KEY": ingest["ingest_key"],
        "TRACELENS_DEMO_EMAIL": EMAIL,
        "TRACELENS_DEMO_PASSWORD": PASSWORD,
        "GF_SECURITY_ADMIN_PASSWORD": grafana_password,
        "GRAFANA_ADMIN_PASSWORD": grafana_password,
        "LIVE_AUTH_SECRET": secrets.token_urlsafe(48),
        "LIVE_LAB_ORG_SLUG": ORG_SLUG,
        "LIVE_LAB_API_URL": "http://127.0.0.1:8001",
        "LIVE_LAB_FRONTEND_URL": "http://localhost:5174",
        "LIVE_LAB_GRAFANA_URL": "http://localhost:3000",
        "LIVE_LAB_PROMETHEUS_URL": "http://localhost:9090",
        "LIVE_LAB_ALERTMANAGER_URL": "http://localhost:9093",
        "LIVE_LAB_DEMO_APP_URL": "http://localhost:8090",
        "LIVE_LAB_GRAFANA_USER": "admin",
        "LIVE_LAB_GRAFANA_PASSWORD": grafana_password,
    }
    env_file = LOCAL / "observability.env"
    env_file.write_text("".join(f"{key}={value}\n" for key, value in values.items()), encoding="utf-8")
    env_file.chmod(0o600)

    alertmanager = f'''global:
  resolve_timeout: 1m
route:
  receiver: tracelens
  group_by: [alertname, service]
  group_wait: 1s
  group_interval: 2s
  repeat_interval: 1h
receivers:
  - name: tracelens
    webhook_configs:
      - url: http://host.docker.internal:8001/api/v1/alerts/alertmanager
        send_resolved: true
        http_config:
          authorization:
            type: Bearer
            credentials: {ingest['ingest_key']}
'''
    config_file = LOCAL / "alertmanager.yml"
    config_file.write_text(alertmanager, encoding="utf-8")
    config_file.chmod(0o644)

    print(f"Live observability tenant: {ORG_SLUG}")
    print(f"Login: {EMAIL} / {PASSWORD}")
    print(f"Project: {project['id']} · Component: {component['id']} ({SERVICE_ID})")
    print(f"OTLP ingest token saved in {env_file}; Alertmanager config saved in {config_file}.")
    print("Keep the generated credentials private; both files are excluded by .gitignore.")


if __name__ == "__main__":
    update_optional_provider_credentials() if len(sys.argv) > 1 \
        and sys.argv[1] == "--update-credentials" else setup()
