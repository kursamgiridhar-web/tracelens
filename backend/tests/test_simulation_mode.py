from datetime import datetime, timezone
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError
from sqlalchemy import func, select

from backend.models import (
    ArchitectureEvent,
    AssumptionLifecycleEvent,
    Component,
    EvidenceRecord,
    Incident,
    IncidentOutcome,
    InvestigationRun,
    OperationalAssumption,
    ProjectMembership,
    User,
    VerificationResult,
)
from backend.schemas import SimulationInvestigationCreate
from backend.security import hash_password
from backend.services import investigation as investigation_service
from backend.services.evidence import record_untrusted_evidence
from backend.services.simulation import (
    SCENARIOS,
    ResolvedSimulation,
    build_simulation_evidence,
)

PASSWORD = "simulation-test-password-42"
KEY = "tl0037-controlled-adversarial"


def _resolved():
    now = datetime(2026, 12, 18, 10, tzinfo=timezone.utc)
    return ResolvedSimulation(SCENARIOS[KEY], uuid4(), uuid4(), uuid4(), uuid4(), now)


def _facts(evidence, *, mode="simulation"):
    return {
        "incident": {"id": "incident", "occurred_at": "2026-12-18T10:00:00+00:00"},
        "component": {"id": "component"}, "environment": "production", "region": "us-east-1",
        "architecture": {"status": "simulation_snapshot", "valid_time": "2026-12-18T10:00:00+00:00",
                          "known_at": "2026-12-18T10:05:00+00:00", "event_ids": []},
        "architecture_events": [], "evidence": evidence, "telemetry_refs": [],
        "telemetry": {"sources": {}}, "mode": mode, "data_classification": "synthetic",
    }


def _lead(evidence_id="sim:tl0037-controlled-adversarial:deploy-audit"):
    return {"status": "model_generated", "root_cause_claims": [{
        "claim": "The pool reduction caused pressure", "explanation": "The cap fell.",
        "evidence_ids": [evidence_id], "telemetry_refs": [],
    }], "proposed_remediation": None, "proposed_remediation_evidence_ids": []}


def _falsification(**overrides):
    return {"status": "completed", "summary": "Reviewed", "unsupported_claims": [],
            "contradictions": [], "missing_critical_evidence": [], "alternative_survives": False,
            "alternative_evidence_ids": [], **overrides}


def _arbitrate_state(*, simulation=True, evidence=None, blind=None, falsification=None, context=None):
    context = (context or _resolved()) if simulation else None
    rows = evidence or build_simulation_evidence(context, environment="production", region="us-east-1")
    facts = _facts(rows, mode="simulation" if simulation else "production")
    if context is not None:
        facts["incident"]["id"] = str(context.incident_id)
        facts["component"]["id"] = str(context.component_id)
    return {
        "facts": facts,
        "architecture_known_at": datetime(2026, 12, 18, 11, tzinfo=timezone.utc),
        "simulation_context": context,
        "lead_findings": _lead(),
        "challenger_blind": blind or {"status": "completed", "assessment": "Reviewed", "alternative_hypothesis": None},
        "challenger_falsification": falsification or _falsification(),
        "report": {"summary": "Synthetic investigation"},
    }


def test_simulation_request_accepts_only_server_defined_scenario_key():
    assert SimulationInvestigationCreate(scenario_key=KEY).scenario_key == KEY
    with pytest.raises(ValidationError):
        SimulationInvestigationCreate(scenario_key=KEY, evidence_ids=["client-evidence"])


def test_simulation_fixtures_are_unverified_synthetic_and_scope_bound():
    resolved = _resolved()
    rows = build_simulation_evidence(resolved, environment="production", region="us-east-1")
    assert len(rows) == 4
    assert all(row["authority"] == row["source_kind"] == "synthetic" for row in rows)
    assert all(row["verified_at"] is None and row["verification_status"] == "not_provider_verified" for row in rows)
    assert all(row["source_metadata"]["simulation_only"] is True for row in rows)
    assert all(row["incident_id"] == str(resolved.incident_id) for row in rows)


def test_blind_simulation_prompt_is_labeled_and_contains_no_lead_conclusions(monkeypatch):
    seen = []
    monkeypatch.setattr(investigation_service, "get_settings", lambda: SimpleNamespace(groq_api_key=True))
    def fake_post(_settings, *, system_prompt, payload, **_kwargs):
        seen.append({"system": system_prompt, "payload": payload})
        if "lead_findings" in payload:
            return ('{"summary":"Reviewed.","unsupported_claims":[],"contradictions":[],'
                    '"missing_critical_evidence":[],"alternative_survives":false,'
                    '"alternative_evidence_ids":[]}')
        return '{"assessment":"Reviewed synthetic evidence.","alternative_hypothesis":null}'
    monkeypatch.setattr(investigation_service, "_post_groq_json", fake_post)
    facts = _facts(build_simulation_evidence(_resolved(), environment="production", region="us-east-1"))
    state = {"facts": facts, "lead_findings": {"root_cause_claims": [{"claim": "PRIVATE_LEAD"}]}}
    result = investigation_service._challenger_blind(state)
    assert result["challenger_blind"]["status"] == "completed"
    assert "PRIVATE_LEAD" not in str(seen[0]["payload"])
    assert "simulation-only" in seen[0]["system"].lower()
    assert "synthetic" in str(seen[0]["payload"]).lower()
    state["lead_findings"] = {"root_cause_claims": [{"claim": "PRIVATE_LEAD"}]}
    state["challenger_blind"] = result["challenger_blind"]
    falsification = investigation_service._challenger_falsify(state)
    assert falsification["challenger_falsification"]["status"] == "completed"
    assert "PRIVATE_LEAD" in str(seen[1]["payload"])
    assert "simulation-only" in seen[1]["system"].lower()


def test_simulation_arbitration_can_use_independent_fixture_sources_but_production_cannot():
    context = _resolved()
    rows = build_simulation_evidence(context, environment="production", region="us-east-1")
    refs = ["sim:tl0037-controlled-adversarial:pool-metrics",
            "sim:tl0037-controlled-adversarial:trace-spans"]
    blind = {"status": "completed", "assessment": "Alternative supported.",
             "alternative_hypothesis": {"claim": "Trace delay preceded checkout", "explanation": "Independent signals.",
                                        "supporting_evidence_ids": refs, "contradicting_evidence_ids": []}}
    falsification = _falsification(alternative_survives=True, alternative_evidence_ids=refs)
    sim_state = _arbitrate_state(simulation=True, evidence=rows, blind=blind,
                                 falsification=falsification, context=context)
    result = investigation_service._arbitrate(sim_state)
    assert result["arbitration"]["outcome"] == "contested_human_triage"
    assert result["arbitration"]["trust_context"] == "simulation_only"

    prod_state = _arbitrate_state(simulation=False, evidence=rows, blind=blind, falsification=falsification)
    production = investigation_service._arbitrate(prod_state)
    assert production["arbitration"]["outcome"] == "abstain_human_triage"
    assert production["arbitration"]["validated_evidence_ids"] == []


def test_simulation_verification_is_skipped_without_creating_result_rows():
    resolved = _resolved()
    state = {
        "simulation_context": resolved, "candidates": [], "architecture_status": "historical",
        "organization_id": UUID("00000000-0000-4000-8000-000000000001"),
        "project_id": UUID("00000000-0000-4000-8000-000000000002"),
        "incident_id": resolved.incident_id,
        "architecture_valid_time": resolved.occurred_at,
        "architecture_known_at": datetime(2026, 12, 18, 11, tzinfo=timezone.utc),
        "facts": {"incident": {"occurred_at": resolved.occurred_at.isoformat(), "title": "fixture"},
                  "architecture": {"status": "simulation_snapshot", "valid_time": resolved.occurred_at.isoformat(),
                                       "known_at": "2026-12-18T11:00:00+00:00", "attributes": {},
                                       "dependencies": [], "conflicts": [], "event_ids": []},
                  "evidence": [], "telemetry_refs": [], "telemetry": {}, "component": {"id": str(resolved.component_id)},
                  "environment": "production", "region": "us-east-1"},
        "component_id": resolved.component_id, "environment": "production", "region": "us-east-1",
        "report": {"summary": "Synthetic"},
    }
    report = investigation_service._verify(state)["report"]
    assert report["verification_status"] == "skipped_simulation"
    assert report["verification"] == []
    assert report["mode"] == "simulation"
    assert report["data_classification"] == "synthetic"


def _auth(client):
    slug = f"sim-{uuid4().hex[:10]}"
    email = f"owner-{uuid4().hex[:8]}@example.com"
    assert client.post("/api/v1/auth/register", json={"organization_name": "Simulation tests",
        "organization_slug": slug, "email": email, "password": PASSWORD}).status_code == 201
    token = client.post("/api/v1/auth/login", json={"organization_slug": slug, "email": email,
        "password": PASSWORD}).json()["access_token"]
    return slug, email, {"Authorization": f"Bearer {token}"}


def _create_project(client, headers, slug):
    response = client.post("/api/v1/projects", headers=headers,
                           json={"name": slug, "slug": slug.lower()})
    assert response.status_code == 201, response.text
    return response.json()


def _create_cross_project_engineer(client, sessions, owner_email, organization_id, project, slug):
    email = f"outside-{uuid4().hex[:8]}@example.com"
    with sessions() as db:
        assert db.scalar(select(User).where(User.email == owner_email)) is not None
        db.add(User(organization_id=UUID(organization_id), email=email,
                    password_hash=hash_password(PASSWORD), role="member"))
        db.flush()
        actor = db.scalar(select(User).where(User.email == email))
        db.add(ProjectMembership(organization_id=UUID(organization_id), project_id=UUID(project["id"]),
                                 user_id=actor.id, role="engineer"))
        db.commit()
    token = client.post("/api/v1/auth/login", json={"organization_slug": slug,
        "email": email, "password": PASSWORD}).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_simulation_endpoint_is_project_scoped_persists_only_report_and_keeps_production_route_blocked(
    postgres_api, monkeypatch,
):
    from backend import api
    client, sessions = postgres_api
    slug, email, owner_headers = _auth(client)
    other_project = _create_project(client, owner_headers, f"Other-{uuid4().hex[:5]}")
    simulation_project = _create_project(client, owner_headers, f"Simulation-{uuid4().hex[:5]}")
    other_headers = _create_cross_project_engineer(
        client, sessions, email, client.get("/api/v1/auth/me", headers=owner_headers).json()["organization_id"],
        other_project, slug,
    )
    component_response = client.post("/api/v1/components", headers=owner_headers, json={
        "project_id": simulation_project["id"], "external_id": "synthetic-service",
        "name": "Synthetic service", "kind": "service", "environment": "production", "region": "us-east-1",
    })
    incident_response = client.post("/api/v1/incidents", headers=owner_headers, json={
        "project_id": simulation_project["id"], "title": "Synthetic scenario incident",
        "occurred_at": "2026-12-18T10:00:00Z",
    })
    component, incident = component_response.json(), incident_response.json()
    org_id = UUID(client.get("/api/v1/auth/me", headers=owner_headers).json()["organization_id"])
    scenario = SCENARIOS[KEY]
    with sessions() as db:
        component_model = db.get(Component, UUID(component["id"]))
        for fixture in scenario.evidence_fixtures:
            record_untrusted_evidence(db, organization_id=org_id, component_id=component_model.id,
                incident_id=UUID(incident["id"]), provider=fixture["provider"], source_ref=fixture["source_ref"],
                evidence_type=fixture["evidence_type"], payload=fixture["payload"],
                observed_at=datetime(2026, 12, 18, 9, 57, tzinfo=timezone.utc), authority="synthetic",
                environment="production", region="us-east-1",
                source_metadata={"fixture_marker": scenario.fixture_marker, "provider_connected": False})
        incident_model = db.get(Incident, UUID(incident["id"]))
        incident_model.status = "resolved"
        db.add(IncidentOutcome(
            organization_id=org_id, project_id=UUID(simulation_project["id"]),
            incident_id=UUID(incident["id"]), component_id=UUID(component["id"]),
            confirmed_by=db.scalar(select(User.id).where(User.email == email)),
            root_cause="synthetic simulation database outcome",
            remediation="synthetic simulation remediation", outcome="synthetic result",
            lessons="synthetic lesson", memory_status="not_configured", memory_scope="project",
        ))
        db.commit()

    from backend.services.experience_memory import recall_local_experiences
    with sessions() as db:
        assert recall_local_experiences(
            db, org_id, UUID(simulation_project["id"]), "synthetic simulation database outcome",
        ) == []

    assert client.get("/api/v1/simulations/scenarios", headers=other_headers).json() == []
    assert client.post("/api/v1/simulations/investigations", headers=other_headers,
                       json={"scenario_key": KEY}).status_code == 404
    assert client.post("/api/v1/simulations/investigations", headers=owner_headers,
                       json={"scenario_key": "client-created"}).status_code == 404
    assert client.post("/api/v1/simulations/investigations", headers=owner_headers,
                       json={"scenario_key": KEY, "evidence_ids": ["arbitrary"]}).status_code == 422
    assert client.post(f"/api/v1/incidents/{incident['id']}/investigations", headers=owner_headers,
                       json={"component_id": component["id"], "environment": "production", "region": "us-east-1"}).status_code == 409
    assert client.post(f"/api/v1/incidents/{incident['id']}/investigations", headers=other_headers,
                       json={"component_id": component["id"], "environment": "production", "region": "us-east-1"}).status_code == 404
    assert client.post(f"/api/v1/incidents/{incident['id']}/resolve", headers=owner_headers, json={
        "component_id": component["id"], "root_cause": "synthetic simulation outcome",
        "remediation": "synthetic remediation", "outcome": "synthetic result",
    }).status_code == 409
    simulation_recall = client.post("/api/v1/memory/recall", headers=owner_headers,
                                    json={"project_id": simulation_project["id"], "query": "synthetic"})
    assert simulation_recall.status_code == 200
    assert simulation_recall.json() == {"status": "simulation_isolated", "memories": []}

    monkeypatch.setattr(api, "run_investigation", lambda **kwargs: {
        "mode": "simulation", "data_classification": "synthetic", "scenario_key": KEY,
        "verification_status": "skipped_simulation", "verification": [],
        "simulation_notice": "Synthetic simulation result; not a production incident verdict.",
    })
    prohibited = [Incident, EvidenceRecord, ArchitectureEvent, OperationalAssumption,
                  AssumptionLifecycleEvent, VerificationResult]
    with sessions() as db:
        before = {model: db.scalar(select(func.count()).select_from(model)) for model in prohibited}
    created = client.post("/api/v1/simulations/investigations", headers=owner_headers,
                          json={"scenario_key": KEY})
    assert created.status_code == 201, created.text
    run = created.json()
    assert run["report"]["mode"] == "simulation"
    assert run["report"]["data_classification"] == "synthetic"
    assert run["report"]["verification_status"] == "skipped_simulation"
    with sessions() as db:
        after = {model: db.scalar(select(func.count()).select_from(model)) for model in prohibited}
        assert db.get(InvestigationRun, UUID(run["id"])) is not None
    assert after == before
    retrieved = client.get(f"/api/v1/investigations/{run['id']}", headers=owner_headers)
    assert retrieved.status_code == 200
    assert retrieved.json()["report"]["mode"] == "simulation"
    assert client.get(f"/api/v1/investigations/{run['id']}", headers=other_headers).status_code == 404
