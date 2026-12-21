from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from uuid import uuid4

import pytest

from backend.models import Component
from backend.services import telemetry


def test_shared_provider_queries_keep_selectors_but_withhold_unverified_samples(monkeypatch):
    organization_id = uuid4()
    component = Component(
        id=uuid4(), external_id="svc:orders-api", name="orders-api", kind="service",
        environment="production", region="eu-west-1",
    )
    monkeypatch.setattr(telemetry, "get_settings", lambda: SimpleNamespace(
        prometheus_url="http://prometheus:9090", tempo_url="http://tempo:3200",
        loki_url="http://loki:3100", telemetry_auth_token=None, telemetry_mode="providers",
    ))
    calls = []

    class Response:
        def __init__(self, data):
            self.data = data

        def raise_for_status(self):
            return None

        def json(self):
            return self.data

    def fake_get(url, *, headers, params, timeout):
        calls.append((url, headers, params, timeout))
        if "prometheus" in url:
            return Response({"status": "success", "data": {"result": [{
                "metric": {"tracelens_project_id": "spoofed-project"},
                "values": [[1, "100"]],
            }]}})
        if "tempo" in url:
            return Response({"traces": [{"traceID": "trace-1",
                                          "resource": {"project.id": "spoofed-project"}}]})
        return Response({"status": "success", "data": {"result": [{
            "stream": {"tracelens_project_id": "spoofed-project"},
            "values": [["1", "private log"]],
        }]}})

    monkeypatch.setattr(telemetry.httpx, "get", fake_get)
    end = datetime.now(timezone.utc)
    result = telemetry.query_component_telemetry(
        organization_id=organization_id, component=component, start=end - timedelta(minutes=5), end=end,
    )
    for source in ("prometheus", "tempo", "loki"):
        assert result["sources"][source]["status"] == "insufficiently_scoped"
        assert result["sources"][source]["connectivity_status"] == "connected"
        assert result["sources"][source]["scope_status"] == "unverified"
    assert result["sources"]["prometheus"]["metrics"] == []
    assert result["sources"]["tempo"]["traces"] == []
    assert result["sources"]["loki"]["streams"] == []
    assert len(calls) == 7
    prometheus_queries = [call[2]["query"] for call in calls if "prometheus" in call[0]]
    assert all(str(organization_id) in query and component.external_id in query
               and "deployment_environment_name" in query for query in prometheus_queries)
    tempo_call = next(call for call in calls if "tempo" in call[0])
    assert str(organization_id) in tempo_call[2]["q"]
    assert component.external_id in tempo_call[2]["q"]
    loki_call = next(call for call in calls if "loki" in call[0])
    assert str(organization_id) in loki_call[2]["query"]
    assert "deployment_environment_name" in loki_call[2]["query"]
    assert loki_call[1]["X-Scope-OrgID"] == str(organization_id)


@pytest.mark.parametrize("provider", ["prometheus", "tempo", "loki"])
def test_project_label_spoofing_never_exposes_provider_samples(monkeypatch, provider):
    organization_id = uuid4()
    component = Component(id=uuid4(), external_id="orders-api", name="orders-api",
                          kind="service", environment="production", region="us-east-1")
    monkeypatch.setattr(telemetry, "get_settings", lambda: SimpleNamespace(
        prometheus_url="http://prometheus", tempo_url="http://tempo", loki_url="http://loki",
        telemetry_auth_token=None, telemetry_mode="providers",
    ))

    class Response:
        def raise_for_status(self):
            return None

        def json(self):
            if provider == "prometheus":
                return {"status": "success", "data": {"result": [{
                    "metric": {"tracelens_project_id": "another-project"},
                    "values": [[1, "99"]],
                }]}}
            if provider == "tempo":
                return {"traces": [{"traceID": "foreign-trace",
                                     "resource": {"project.id": "another-project"}}]}
            return {"status": "success", "data": {"result": [{
                "stream": {"tracelens_project_id": "another-project"},
                "values": [["1", "foreign-log"]],
            }]}}

    monkeypatch.setattr(telemetry.httpx, "get", lambda *_args, **_kwargs: Response())
    end = datetime.now(timezone.utc)
    result = telemetry.query_component_telemetry(
        organization_id=organization_id, component=component,
        start=end - timedelta(minutes=5), end=end,
    )
    source = result["sources"][provider]
    assert source["status"] == "insufficiently_scoped"
    assert source["connectivity_status"] == "connected"
    assert source["scope_status"] == "unverified"
    assert source.get("metrics", {}) in ([], {})
    assert source.get("traces", []) == []
    assert source.get("streams", []) == []


def test_unscoped_provider_responses_are_withheld_but_health_is_reported(monkeypatch):
    component = Component(id=uuid4(), external_id="orders-api", name="orders-api",
                          kind="service", environment="production")
    monkeypatch.setattr(telemetry, "get_settings", lambda: SimpleNamespace(
        prometheus_url="http://prometheus", tempo_url="http://tempo", loki_url="http://loki",
        telemetry_auth_token=None, telemetry_mode="providers",
    ))

    class Response:
        def __init__(self, url):
            self.url = url

        def raise_for_status(self):
            return None

        def json(self):
            if "prometheus" in self.url:
                return {"status": "success", "data": {"result": [{"values": [[1, "1"]]}]}}
            if "tempo" in self.url:
                return {"traces": [{"traceID": "unscoped-trace"}]}
            return {"status": "success", "data": {"result": [{"values": [["1", "unscoped-log"]]}]}}

    monkeypatch.setattr(telemetry.httpx, "get", lambda url, **_kwargs: Response(url))
    end = datetime.now(timezone.utc)
    result = telemetry.query_component_telemetry(
        organization_id=uuid4(), component=component,
        start=end - timedelta(minutes=5), end=end,
    )
    for provider in ("prometheus", "tempo", "loki"):
        source = result["sources"][provider]
        assert source["status"] == "insufficiently_scoped"
        assert source["connectivity_status"] == "connected"
        assert source["scope_status"] == "unverified"
    assert result["sources"]["prometheus"]["metrics"] == []
    assert result["sources"]["tempo"]["traces"] == []
    assert result["sources"]["loki"]["streams"] == []


def test_authenticated_project_otlp_evidence_remains_available():
    organization_id = uuid4()
    component = Component(id=uuid4(), external_id="orders-api", name="orders-api",
                          kind="service", environment="production", region="us-east-1")
    end = datetime.now(timezone.utc)
    evidence = SimpleNamespace(
        id=uuid4(), organization_id=organization_id, authority="authoritative",
        source_kind="provider", source_metadata={
            "provider_connected": True, "classification": "project_credential_provider",
            "signal": "traces",
        }, observed_at=end - timedelta(minutes=1), verified_at=end - timedelta(seconds=30),
        recorded_at=end - timedelta(seconds=20), environment=component.environment,
        region=component.region, payload={"data": {"traceId": "project-bound-trace"}},
    )

    class DB:
        def scalars(self, _statement):
            return iter([evidence])

    class EmptyExternalAdapter:
        def query(self, **_kwargs):
            return {"scope": {}, "sources": {}}

    result = telemetry.query_component_telemetry(
        organization_id=organization_id, component=component,
        start=end - timedelta(minutes=5), end=end, adapter=EmptyExternalAdapter(), db=DB(),
    )
    assert result["sources"]["otlp"]["status"] == "connected"
    assert result["sources"]["otlp"]["traces"][0]["traceID"] == "project-bound-trace"


def test_telemetry_rejects_naive_or_reversed_time_range():
    component = Component(
        id=uuid4(), external_id="svc:orders-api", name="orders-api", kind="service",
        environment="production",
    )
    with pytest.raises(ValueError, match="timezone-aware"):
        telemetry.query_component_telemetry(
            organization_id=uuid4(), component=component, start=datetime(2026, 1, 1),
        )


def test_grafana_link_is_withheld_without_verified_provider_scope(monkeypatch):
    organization_id = uuid4()
    component = Component(id=uuid4(), external_id="orders-api", name="orders-api",
                          kind="service", environment="production", region="eu-west-1")
    settings = SimpleNamespace(prometheus_url=None, tempo_url=None, loki_url=None,
                               telemetry_auth_token=None, grafana_url="https://grafana.example",
                               grafana_dashboard_uid="sre-overview", telemetry_mode="providers")
    monkeypatch.setattr(telemetry, "get_settings", lambda: settings)
    end = datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc)
    result = telemetry.query_component_telemetry(organization_id=organization_id,
        component=component, start=end-timedelta(minutes=5), end=end)
    link = result["grafana"]
    assert link["status"] == "insufficiently_scoped"
    assert link["scope_status"] == "unverified"
    assert link["dashboard_url"] is None
    assert link["data_source"] == "visualization_only"
    assert "grafana" not in result["sources"]
