import json
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest
from fastapi import HTTPException

from backend.api import _confirmed_investigation_context, _source_investigation_run
from backend.services import investigation as investigation_service
from backend.services.investigation import _parse_investigation_output, _telemetry_references


def test_investigation_references_keep_otlp_evidence_separate_from_provider_data():
    references = _telemetry_references({"sources": {
        "prometheus": {"status": "connected", "metrics": [{"name": "request_total", "status": "success",
                                                                   "result": [{"values": [[1, "3"]]}]}]},
        "tempo": {"status": "connected", "traces": [{"traceID": "provider-trace"}]},
        "loki": {"status": "connected", "streams": [{"values": [[1, "line"]]}]},
        "otlp": {
            "traces": [{"evidence_id": "trace-evidence"}],
            "metrics": [{"evidence_id": "metric-evidence"}],
            "logs": [{"evidence_id": "log-evidence"}],
        },
    }})

    assert references == [
        "prometheus:request_total", "tempo:provider-trace", "loki:0",
        "otlp:traces:trace-evidence", "otlp:metrics:metric-evidence",
        "otlp:logs:log-evidence",
    ]


def test_empty_unavailable_and_synthetic_telemetry_cannot_support_production_claims():
    telemetry = {"sources": {
        "prometheus": {"status": "connected", "metrics": [{"name": "empty", "status": "success", "result": []}]},
        "tempo": {"status": "unavailable", "traces": [{"traceID": "failed"}]},
        "loki": {"status": "synthetic", "streams": [{"values": [[1, "fixture"]]}]},
    }}
    assert _telemetry_references(telemetry) == []
    assert _telemetry_references(telemetry, allow_synthetic=True) == ["loki:0"]


def test_investigation_output_accepts_separate_telemetry_refs_and_structured_checks():
    parsed = _parse_investigation_output(json.dumps({
        "summary": "Pool pressure increased after a database request failure.",
        "hypotheses": [{
            "title": "Database pool saturation",
            "rationale": "The correlated request telemetry shows failed database work.",
            "evidence_ids": ["evidence-1"],
            "telemetry_refs": ["prometheus:http_server_request_total", "loki:0"],
            "confidence": 0.87,
        }],
        "recommended_checks": [{"check": "Inspect active connection counts."}],
    }))

    hypothesis = parsed.hypotheses[0]
    assert hypothesis.evidence_ids == ["evidence-1"]
    assert hypothesis.telemetry_refs == ["prometheus:http_server_request_total", "loki:0"]
    assert parsed.recommended_checks == ["Inspect active connection counts."]


def test_investigation_output_accepts_fallback_model_checks():
    parsed = _parse_investigation_output(json.dumps({
        "summary": "The connection pool needs inspection.",
        "hypotheses": [],
        "recommended_checks": [{"description": "Check the worker connection limit."}],
    }))

    assert parsed.recommended_checks == ["Check the worker connection limit."]


def test_missing_incident_occurrence_time_abstains_instead_of_using_current_architecture(monkeypatch):
    incident = SimpleNamespace(
        id=uuid4(), project_id=uuid4(), occurred_at=None,
        title="Missing occurrence time", description="",
    )
    component = SimpleNamespace(
        id=uuid4(), external_id="svc:test", name="test", kind="service",
    )
    organization_id = uuid4()
    known_at = datetime.now(timezone.utc)
    db = Mock()
    db.scalar.side_effect = [incident, component, known_at]
    db.scalars.return_value = []
    monkeypatch.setattr(
        investigation_service, "query_component_telemetry", lambda **_kwargs: {"sources": {}}
    )

    collected = investigation_service._collect({
        "db": db, "organization_id": organization_id, "incident_id": incident.id,
        "project_id": incident.project_id, "component_id": component.id,
        "environment": "production", "region": None, "query": "",
    })

    assert collected["architecture_status"] == "unavailable"
    assert collected["architecture_valid_time"] is None
    assert collected["facts"]["architecture"]["reason"] == "incident_occurrence_time_missing_or_invalid"
    assert collected["facts"]["architecture_events"] == []

    monkeypatch.setattr(
        investigation_service, "verify_remediation",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(AssertionError("verification must abstain")),
    )
    remediation = SimpleNamespace(id=uuid4(), title="Test remediation", strategy="Test strategy")
    state = {
        **collected, "db": db, "organization_id": organization_id,
        "project_id": incident.project_id, "actor": SimpleNamespace(),
        "component_id": component.id, "incident_id": incident.id,
        "environment": "production", "region": None, "candidates": [remediation],
        "report": {"summary": "Investigation report"},
    }
    result = investigation_service._verify(state)
    assert result["report"]["verification"][0]["verdict"] == "REQUIRES_REVALIDATION"
    assert result["report"]["verification"][0]["explanation"]["decision_reason"] == (
        "incident_occurrence_time_missing_or_invalid"
    )
    assert result["report"]["architecture_context"]["mode"] == "historical_unavailable"
    assert result["report"]["architecture_context"]["valid_time"] is None
    assert result["report"]["architecture_context"]["reason"] == (
        "incident_occurrence_time_missing_or_invalid"
    )
    assert result["report"]["architecture_context"]["snapshot"] is None
    assert result["report"]["architecture_context"]["scope"] == {
        "organization_id": str(organization_id), "project_id": str(incident.project_id),
        "incident_id": str(incident.id), "component_id": str(component.id),
        "environment": "production", "region": None,
    }


def test_confirmed_investigation_context_preserves_original_snapshot_and_cutoff():
    organization_id, project_id, incident_id, component_id, run_id = (uuid4() for _ in range(5))
    occurred_at = datetime(2026, 12, 19, 10, 0, tzinfo=timezone.utc)
    known_at = datetime(2026, 12, 19, 10, 1, tzinfo=timezone.utc)
    component = SimpleNamespace(id=component_id, environment="production", region="us-east-1")
    incident = SimpleNamespace(id=incident_id, organization_id=organization_id,
                               project_id=project_id, occurred_at=occurred_at)
    scope = {"organization_id": str(organization_id), "project_id": str(project_id),
             "incident_id": str(incident_id), "component_id": str(component_id),
             "environment": "production", "region": "us-east-1"}
    snapshot = {"attributes": {"database.pool": 40}, "dependencies": ["postgres"],
                "conflicts": {}, "event_ids": [str(uuid4())]}
    run = SimpleNamespace(
        id=run_id, organization_id=organization_id, project_id=project_id,
        incident_id=incident_id, component_id=component_id,
        report={"architecture_context": {"status": "historical", "mode": "historical_incident",
            "valid_time": occurred_at.isoformat(), "known_at": known_at.isoformat(),
            "scope": scope, "snapshot": snapshot}},
    )

    context = _confirmed_investigation_context(run, incident, component)
    assert context == {"status": "historical", "reason": None,
                       "source_investigation_run_id": str(run_id),
                       "valid_time": occurred_at.isoformat(), "known_at": known_at.isoformat(),
                       "scope": scope, "snapshot": snapshot}


@pytest.mark.parametrize("report", [{}, {"architecture_context": {"status": "historical"}}])
def test_legacy_or_incomplete_investigation_reports_remain_unknown(report):
    organization_id, project_id, incident_id, component_id = (uuid4() for _ in range(4))
    incident = SimpleNamespace(id=incident_id, organization_id=organization_id,
                               project_id=project_id,
                               occurred_at=datetime.now(timezone.utc))
    component = SimpleNamespace(id=component_id, environment="production", region=None)
    run = SimpleNamespace(id=uuid4(), organization_id=organization_id,
                          project_id=project_id, incident_id=incident_id,
                          component_id=component_id, report=report)

    assert _confirmed_investigation_context(run, incident, component) == {
        "status": "unknown", "reason": "persisted_snapshot_missing_or_incomplete",
    }


def test_snapshot_scope_mismatch_is_unknown_and_never_repaired_from_current_state():
    organization_id, project_id, incident_id, component_id = (uuid4() for _ in range(4))
    occurred_at = datetime.now(timezone.utc)
    component = SimpleNamespace(id=component_id, environment="production", region=None)
    incident = SimpleNamespace(id=incident_id, organization_id=organization_id,
                               project_id=project_id, occurred_at=occurred_at)
    run = SimpleNamespace(id=uuid4(), organization_id=organization_id,
        project_id=project_id, incident_id=incident_id, component_id=component_id,
        report={"architecture_context": {"status": "historical", "mode": "historical_incident",
            "valid_time": occurred_at.isoformat(), "known_at": occurred_at.isoformat(),
            "scope": {"project_id": str(uuid4())},
            "snapshot": {"attributes": {}, "dependencies": [], "conflicts": {}, "event_ids": []}}})

    assert _confirmed_investigation_context(run, incident, component) == {
        "status": "unknown", "reason": "persisted_snapshot_scope_mismatch",
    }


def test_multiple_matching_investigation_runs_are_not_guessed():
    organization_id, project_id, incident_id, component_id = (uuid4() for _ in range(4))
    incident = SimpleNamespace(id=incident_id, project_id=project_id)
    component = SimpleNamespace(id=component_id)
    user = SimpleNamespace(organization_id=organization_id)
    runs = [SimpleNamespace(id=uuid4(), status="completed") for _ in range(2)]

    class DB:
        def scalars(self, _statement):
            return iter(runs)

    assert _source_investigation_run(DB(), user, incident, component, None) is None


def test_explicit_cross_scope_investigation_run_is_rejected():
    organization_id, project_id, other_project_id, incident_id, component_id = (uuid4() for _ in range(5))
    incident = SimpleNamespace(id=incident_id, project_id=project_id)
    component = SimpleNamespace(id=component_id)
    user = SimpleNamespace(organization_id=organization_id)
    run = SimpleNamespace(id=uuid4(), project_id=other_project_id,
                          incident_id=incident_id, component_id=component_id,
                          status="completed")

    class DB:
        def scalar(self, _statement):
            return run

    with pytest.raises(HTTPException) as error:
        _source_investigation_run(DB(), user, incident, component, run.id)
    assert error.value.status_code == 404
