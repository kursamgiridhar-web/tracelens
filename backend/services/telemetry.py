"""Read-only observability adapter with mandatory tenant and service selectors."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Any, Protocol
from uuid import UUID

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.models import Component, EvidenceRecord
from backend.services.evidence import is_trusted_provider_evidence


class TelemetryAdapter(Protocol):
    def query(self, *, organization_id: UUID, component: Component,
              start: datetime, end: datetime) -> dict[str, Any]: ...


class ObservabilityAdapter:
    """Check configured providers without treating selectors as tenant proof.

    The current configuration uses shared provider URLs and, optionally, one shared
    token. Labels, TraceQL predicates, and X-Scope-OrgID are query selectors; none
    independently proves that the provider authenticated the requested project.
    Until a server-owned provider-tenant binding exists, provider samples stay out
    of the response while connectivity diagnostics remain available.
    """

    def __init__(self, *, timeout_seconds: float = 2.0):
        self.settings = get_settings()
        self.timeout = timeout_seconds

    def _headers(self, organization_id: UUID) -> dict[str, str]:
        headers = {"X-Scope-OrgID": str(organization_id)}
        if self.settings.telemetry_auth_token:
            headers["Authorization"] = f"Bearer {self.settings.telemetry_auth_token.get_secret_value()}"
        return headers

    def _get(self, url: str, *, headers: dict[str, str], params: dict[str, Any]) -> dict[str, Any]:
        response = httpx.get(url, headers=headers, params=params, timeout=self.timeout)
        response.raise_for_status()
        payload = response.json()
        return payload if isinstance(payload, dict) else {"data": payload}

    def query(self, *, organization_id: UUID, component: Component,
              start: datetime, end: datetime) -> dict[str, Any]:
        settings = self.settings
        headers = self._headers(organization_id)
        org = json.dumps(str(organization_id))
        service = json.dumps(component.external_id)
        environment = json.dumps(component.environment)
        region = json.dumps(component.region or "")
        start_epoch, end_epoch = start.timestamp(), end.timestamp()
        results: dict[str, Any] = {
            "scope": {"organization_id": str(organization_id), "component_id": str(component.id),
                      "service_name": component.external_id, "environment": component.environment,
                      "region": component.region, "start": start.isoformat(), "end": end.isoformat()},
            "sources": {},
        }
        # Dashboard variables are selectors, not an authorization boundary. Do not
        # emit a link that could display data from an unverified provider tenant.
        grafana_url = getattr(settings, "grafana_url", None)
        if grafana_url:
            results["grafana"] = {
                "status": "insufficiently_scoped",
                "scope_status": "unverified",
                "dashboard_url": None,
                "data_source": "visualization_only",
            }
        else:
            results["grafana"] = {"status": "not_configured", "data_source": "visualization_only"}
        if settings.prometheus_url:
            selectors = (f"tracelens_organization_id={org},service_name={service},"
                         f"deployment_environment_name={environment},cloud_region={region}")
            successful_queries = 0
            errors: list[str] = []
            for metric in ("up", "http_server_request_total", "http_server_request_duration_seconds",
                           "process_cpu_usage", "process_resident_memory_bytes"):
                try:
                    payload = self._get(
                        f"{settings.prometheus_url.rstrip('/')}/api/v1/query_range", headers=headers,
                        params={"query": f"{metric}{{{selectors}}}", "start": start_epoch,
                                "end": end_epoch, "step": "30s"},
                    )
                    data = payload.get("data")
                    if (payload.get("status") != "success" or not isinstance(data, dict)
                            or not isinstance(data.get("result"), list)):
                        errors.append("invalid_provider_response")
                        continue
                    successful_queries += 1
                except (httpx.HTTPError, ValueError) as exc:
                    errors.append(type(exc).__name__)
            if successful_queries:
                connectivity_status = "connected" if not errors else "partially_available"
                status = "insufficiently_scoped"
            elif "invalid_provider_response" in errors:
                connectivity_status = "query_failed"
                status = "query_failed"
            else:
                connectivity_status = "unreachable"
                status = "unavailable"
            results["sources"]["prometheus"] = {
                "status": status, "connectivity_status": connectivity_status,
                "scope_status": "unverified", "metrics": [],
                "errors": list(dict.fromkeys(errors)),
            }
        else:
            results["sources"]["prometheus"] = {
                "status": "not_configured", "connectivity_status": "not_configured",
                "scope_status": "not_configured", "metrics": [],
            }

        if settings.tempo_url:
            traceql = (f"{{ resource.tracelens.organization.id = {org} && "
                       f"resource.service.name = {service} && "
                       f"resource.deployment.environment.name = {environment} && "
                       f"resource.cloud.region = {region} }}")
            try:
                payload = self._get(f"{settings.tempo_url.rstrip('/')}/api/search", headers=headers,
                                    params={"q": traceql, "start": int(start_epoch),
                                            "end": int(end_epoch), "limit": 50})
                if (not isinstance(payload.get("traces", []), list)
                        or ("metrics" in payload and not isinstance(payload.get("metrics"), dict))):
                    raise ValueError("invalid_provider_response")
                results["sources"]["tempo"] = {
                    "status": "insufficiently_scoped", "connectivity_status": "connected",
                    "scope_status": "unverified", "traces": [], "metrics": {},
                }
            except (httpx.HTTPError, ValueError) as exc:
                error = "invalid_provider_response" if str(exc) == "invalid_provider_response" else type(exc).__name__
                results["sources"]["tempo"] = {
                    "status": "query_failed" if error == "invalid_provider_response" else "unavailable",
                    "connectivity_status": "query_failed" if error == "invalid_provider_response" else "unreachable",
                    "scope_status": "unverified", "traces": [], "metrics": {}, "errors": [error],
                }
        else:
            results["sources"]["tempo"] = {
                "status": "not_configured", "connectivity_status": "not_configured",
                "scope_status": "not_configured", "traces": [],
            }

        if settings.loki_url:
            logql = (f"{{tracelens_organization_id={org},service_name={service},"
                    f"deployment_environment_name={environment},cloud_region={region}}}")
            try:
                payload = self._get(
                    f"{settings.loki_url.rstrip('/')}/loki/api/v1/query_range", headers=headers,
                    params={"query": logql, "start": int(start_epoch * 1_000_000_000),
                            "end": int(end_epoch * 1_000_000_000), "limit": 100,
                            "direction": "backward"},
                )
                data = payload.get("data")
                if (payload.get("status") != "success" or not isinstance(data, dict)
                        or not isinstance(data.get("result"), list)):
                    raise ValueError("invalid_provider_response")
                results["sources"]["loki"] = {
                    "status": "insufficiently_scoped", "connectivity_status": "connected",
                    "scope_status": "unverified", "streams": [],
                }
            except (httpx.HTTPError, ValueError) as exc:
                error = "invalid_provider_response" if str(exc) == "invalid_provider_response" else type(exc).__name__
                results["sources"]["loki"] = {
                    "status": "query_failed" if error == "invalid_provider_response" else "unavailable",
                    "connectivity_status": "query_failed" if error == "invalid_provider_response" else "unreachable",
                    "scope_status": "unverified", "streams": [], "errors": [error],
                }
        else:
            results["sources"]["loki"] = {
                "status": "not_configured", "connectivity_status": "not_configured",
                "scope_status": "not_configured", "streams": [],
            }
        return results


class SyntheticTelemetryAdapter:
    """Stable demonstration signals, always labeled synthetic and never provider evidence."""

    def query(self, *, organization_id: UUID, component: Component,
              start: datetime, end: datetime) -> dict[str, Any]:
        seed = hashlib.sha256(f"{organization_id}:{component.id}".encode()).digest()
        request_rate = 20 + int.from_bytes(seed[:2], "big") % 180
        p95_ms = 80 + int.from_bytes(seed[2:4], "big") % 1400
        error_rate = round((int.from_bytes(seed[4:6], "big") % 80) / 1000, 3)
        timestamp = end.timestamp()
        trace_id = hashlib.sha256(f"trace:{component.id}:{int(timestamp // 60)}".encode()).hexdigest()[:32]
        return {
            "scope": {"organization_id": str(organization_id), "component_id": str(component.id),
                      "service_name": component.external_id, "environment": component.environment,
                      "region": component.region, "start": start.isoformat(), "end": end.isoformat()},
            "data_classification": "synthetic_fixture",
            "sources": {
                "prometheus": {"status": "synthetic", "metrics": [
                    {"name": "http_server_request_total", "value": request_rate,
                     "unit": "requests/minute", "at": end.isoformat()},
                    {"name": "http_server_request_duration_p95", "value": p95_ms,
                     "unit": "ms", "at": end.isoformat()},
                    {"name": "http_server_error_ratio", "value": error_rate,
                     "unit": "ratio", "at": end.isoformat()},
                ]},
                "tempo": {"status": "synthetic", "traces": [{
                    "traceID": trace_id, "service": component.external_id,
                    "duration_ms": p95_ms, "status": "ERROR" if error_rate > 0.05 else "OK",
                    "start": start.isoformat(), "end": end.isoformat(),
                }]},
                "loki": {"status": "synthetic", "streams": [{
                    "service": component.external_id, "timestamp": end.isoformat(),
                    "line": f"synthetic request sample: rate={request_rate}/min p95={p95_ms}ms error_ratio={error_rate}",
                }]},
            },
        }


def query_component_telemetry(*, organization_id: UUID, component: Component,
                              start: datetime | None = None, end: datetime | None = None,
                              adapter: TelemetryAdapter | None = None,
                              db: Session | None = None) -> dict[str, Any]:
    upper = end or datetime.now(timezone.utc)
    lower = start or upper - timedelta(hours=1)
    if lower.tzinfo is None or upper.tzinfo is None or lower >= upper:
        raise ValueError("Telemetry time range must be timezone-aware and start before end")
    if adapter is None:
        settings = get_settings()
        if settings.telemetry_mode == "synthetic":
            adapter = SyntheticTelemetryAdapter()
        else:
            adapter = ObservabilityAdapter()
    result = (adapter or ObservabilityAdapter()).query(
        organization_id=organization_id, component=component, start=lower, end=upper,
    )
    if db is not None:
        records = db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.organization_id == organization_id,
            EvidenceRecord.component_id == component.id,
            EvidenceRecord.provider == "otlp",
            EvidenceRecord.evidence_type.in_(("telemetry.traces", "telemetry.metrics", "telemetry.logs")),
            EvidenceRecord.observed_at >= lower,
            EvidenceRecord.observed_at <= upper,
        ).order_by(EvidenceRecord.observed_at.desc()).limit(500))
        traces, metrics, logs = [], [], []
        for evidence in records:
            # Historical telemetry can be observed in the requested range and
            # verified later; authority is evaluated at query time, not range end.
            if (not is_trusted_provider_evidence(evidence, known_at=datetime.now(timezone.utc))
                    or evidence.environment != component.environment
                    or evidence.region != component.region):
                continue
            signal = evidence.source_metadata.get("signal")
            item = {**evidence.payload, "evidence_id": str(evidence.id),
                    "observed_at": evidence.observed_at.isoformat()}
            if signal == "traces":
                item["traceID"] = evidence.payload.get("data", {}).get("traceId")
                traces.append(item)
            elif signal == "metrics":
                metrics.append(item)
            elif signal == "logs":
                logs.append(item)
        result["sources"]["otlp"] = {"status": "connected" if traces or metrics or logs else "empty",
                                      "traces": traces, "metrics": metrics, "logs": logs}
    return result
