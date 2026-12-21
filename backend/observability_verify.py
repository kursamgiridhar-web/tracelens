"""Run an end-to-end check against the locally running real observability services."""

from __future__ import annotations

import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpx

ROOT = Path(__file__).resolve().parents[1]
ENV_FILE = ROOT / ".local" / "observability.env"


def _load_env() -> dict[str, str]:
    if not ENV_FILE.exists():
        raise RuntimeError("Missing .local/observability.env; run backend.observability_setup first")
    return dict(line.split("=", 1) for line in ENV_FILE.read_text().splitlines() if line and "=" in line)


def _check(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def _get_json(client: httpx.Client, base: str, path: str, **kwargs: Any) -> Any:
    response = client.get(f"{base}{path}", **kwargs)
    response.raise_for_status()
    return response.json()


def verify() -> dict[str, Any]:
    env = _load_env()
    api = env["LIVE_LAB_API_URL"]
    demo_app = env["LIVE_LAB_DEMO_APP_URL"]
    grafana = env["LIVE_LAB_GRAFANA_URL"]
    prometheus = env["LIVE_LAB_PROMETHEUS_URL"]
    alertmanager = env["LIVE_LAB_ALERTMANAGER_URL"]
    component_id = env["TRACE_LENS_COMPONENT_ID"]
    project_id = env["TRACE_LENS_PROJECT_ID"]
    service_name = env["TRACE_LENS_SERVICE_NAME"]
    with httpx.Client(timeout=8) as client:
        readiness = _get_json(client, api, "/api/v1/ready")
        _check(readiness.get("status") == "ready", "TraceLens API is not ready")
        for name, url, path in (
            ("Prometheus", prometheus, "/-/ready"),
            ("Alertmanager", alertmanager, "/-/ready"),
            ("Loki", "http://localhost:3100", "/ready"),
            ("Tempo", "http://localhost:3200", "/ready"),
            ("Grafana", grafana, "/api/health"),
        ):
            ready_until = time.monotonic() + 60
            while True:
                try:
                    response = client.get(f"{url}{path}")
                    if response.is_success:
                        break
                    last_error = f"HTTP {response.status_code}"
                except httpx.HTTPError as exc:
                    last_error = type(exc).__name__
                if time.monotonic() >= ready_until:
                    raise RuntimeError(f"{name} is unavailable: {last_error}")
                time.sleep(2)
        login = client.post(f"{api}/api/v1/auth/login", json={
            "organization_slug": env["LIVE_LAB_ORG_SLUG"],
            "email": env["TRACELENS_DEMO_EMAIL"],
            "password": env["TRACELENS_DEMO_PASSWORD"],
        })
        login.raise_for_status()
        headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

        generated_requests = 0
        generated_failures = 0
        for _ in range(5):
            response = client.get(f"{demo_app}/work")
            response.raise_for_status()
            generated_requests += 1
        for _ in range(3):
            response = client.get(f"{demo_app}/work", params={"fail": "true"})
            _check(response.status_code == 503, "Demo workload did not emit the expected failing request")
            generated_failures += 1

        deadline = time.monotonic() + 90
        telemetry: dict[str, Any] | None = None
        expected_start = datetime.now(timezone.utc) - timedelta(minutes=5)
        while time.monotonic() < deadline:
            now = datetime.now(timezone.utc)
            params = {"start": expected_start.isoformat(), "end": now.isoformat()}
            telemetry_response = client.get(
                f"{api}/api/v1/telemetry/components/{component_id}",
                headers=headers, params=params,
            )
            telemetry_response.raise_for_status()
            telemetry = telemetry_response.json()
            sources = telemetry["sources"]
            prometheus_items = sources["prometheus"].get("metrics", [])
            has_prometheus_samples = any(
                item.get("result") for item in prometheus_items
                if item.get("name") == "http_server_request_total"
            )
            persisted = sources.get("otlp", {})
            if (has_prometheus_samples and sources["loki"].get("streams")
                    and sources["tempo"].get("traces") and persisted.get("traces")
                    and persisted.get("metrics") and persisted.get("logs")):
                break
            time.sleep(2)
        sources = telemetry["sources"] if telemetry else {}
        _check(sources.get("prometheus", {}).get("status") == "connected",
               f"Prometheus query failed: {sources.get('prometheus')}")
        _check(any(item.get("result") for item in sources["prometheus"].get("metrics", [])
                   if item.get("name") == "http_server_request_total"),
               "Prometheus returned no OTLP workload request series")
        _check(sources.get("loki", {}).get("status") == "connected"
               and sources["loki"].get("streams"), "Loki returned no correlated workload logs")
        _check(sources.get("tempo", {}).get("status") == "connected"
               and sources["tempo"].get("traces"), "Tempo returned no correlated workload traces")
        otlp = sources.get("otlp", {})
        _check(otlp.get("traces") and otlp.get("metrics") and otlp.get("logs"),
               "TraceLens PostgreSQL evidence did not receive all three OTLP signals")

        dashboard_response = client.get(
            f"{grafana}/api/dashboards/uid/tracelens-live",
            auth=(env["LIVE_LAB_GRAFANA_USER"], env["LIVE_LAB_GRAFANA_PASSWORD"]),
        )
        dashboard_response.raise_for_status()
        dashboard = dashboard_response.json().get("dashboard", {})
        _check(dashboard.get("uid") == "tracelens-live", "Provisioned Grafana dashboard is missing")
        _check(telemetry.get("grafana", {}).get("dashboard_url"), "TraceLens did not return its Grafana context link")

        deadline = time.monotonic() + 90
        alert: dict[str, Any] | None = None
        while time.monotonic() < deadline:
            alert_rows = _get_json(
                client, api, f"/api/v1/alerts?project_id={project_id}", headers=headers,
            )
            alert = next((item for item in alert_rows
                          if item["provider"] == "alertmanager-live-lab"
                          and item["external_id"].startswith("alertmanager:")), None)
            if alert and alert.get("incident_id"):
                break
            time.sleep(2)
        _check(alert is not None and alert.get("incident_id"),
               "Alertmanager did not deliver its Prometheus rule alert to TraceLens")
        _check(alert.get("severity") == "critical", "Alertmanager severity was not normalized")

        investigation_response = client.post(
            f"{api}/api/v1/incidents/{alert['incident_id']}/investigation-jobs",
            headers=headers,
            json={"component_id": component_id, "environment": env["TRACE_LENS_ENVIRONMENT"],
                  "region": env["TRACE_LENS_REGION"], "query": "database connection pool exhaustion"},
        )
        investigation_response.raise_for_status()
        job_id = investigation_response.json()["id"]
        deadline = time.monotonic() + 180
        job: dict[str, Any] = {}
        while time.monotonic() < deadline:
            job = _get_json(client, api, f"/api/v1/investigation-jobs/{job_id}", headers=headers)
            if job.get("status") in {"completed", "failed"}:
                break
            time.sleep(2)
        _check(job.get("status") == "completed" and job.get("investigation_id"),
               f"Investigation worker did not complete the job: {job.get('error') or job.get('status')}")
        report = _get_json(client, api, f"/api/v1/investigations/{job['investigation_id']}", headers=headers)
        telemetry_refs = report.get("report", {}).get("provenance", {}).get("telemetry_refs", [])
        _check(any(str(reference).startswith("prometheus:") for reference in telemetry_refs),
               f"Investigation did not cite Prometheus telemetry: {telemetry_refs}")
        _check(any(str(reference).startswith("tempo:") for reference in telemetry_refs),
               "Investigation did not cite Tempo trace context")
        _check(any(str(reference).startswith("loki:") for reference in telemetry_refs),
               "Investigation did not cite Loki log context")

        incidents = _get_json(client, api, "/api/v1/incidents", headers=headers)
        incident = next(item for item in incidents if item["id"] == alert["incident_id"])
        outcome: dict[str, Any] = {}
        if incident["status"] != "resolved":
            resolution_response = client.post(
                f"{api}/api/v1/incidents/{alert['incident_id']}/resolve",
                headers=headers,
                json={"component_id": component_id,
                      "root_cause": "The live workload emitted failed database requests during a connection pool pressure event.",
                      "remediation": "Validated the connection pool settings and restored successful database requests.",
                      "outcome": "Successful workload requests and correlated telemetry were restored.",
                      "lessons": "Use the trace, log, metric, and architecture context before reusing a prior pool remediation."},
            )
            resolution_response.raise_for_status()
            outcome = resolution_response.json()
        else:
            outcomes = _get_json(client, api, "/api/v1/outcomes", headers=headers)
            outcome = next((item for item in outcomes
                            if item["incident_id"] == alert["incident_id"]), {})
        recall_response = client.post(
            f"{api}/api/v1/memory/recall", headers=headers,
            json={"query": "database connection pool failed workload remediation"},
        )
        recall_response.raise_for_status()
        recall = recall_response.json()

    return {
        "status": "verified",
        "organization_slug": env["LIVE_LAB_ORG_SLUG"],
        "service": service_name,
        "generated_requests": generated_requests,
        "generated_failures": generated_failures,
        "provider_samples": {
            "prometheus_series": sum(
                len(metric.get("result", []))
                for metric in sources["prometheus"]["metrics"]
                if isinstance(metric, dict)
            ),
            "loki_streams": max(0, len(sources["loki"]["streams"]) - len(otlp["logs"])),
            "tempo_traces": max(0, len(sources["tempo"]["traces"]) - len(otlp["traces"])),
            "persisted_otlp": {signal: len(otlp[signal]) for signal in ("traces", "metrics", "logs")},
        },
        "alertmanager_alert_id": alert["id"],
        "incident_id": alert["incident_id"],
        "investigation_id": report["id"],
        "ai_status": report["report"].get("ai_status"),
        "hindsight_retention_status": outcome.get("memory_status", "already_resolved"),
        "hindsight_recall_status": recall.get("status"),
        "hindsight_recalled_experiences": len(recall.get("memories", [])),
        "investigation_telemetry_refs": telemetry_refs,
        "groq_configured": bool(env.get("GROQ_API_KEY")),
        "grafana_dashboard_uid": dashboard["uid"],
        "grafana_dashboard_url": telemetry["grafana"]["dashboard_url"],
    }


if __name__ == "__main__":
    print(json.dumps(verify(), indent=2))
