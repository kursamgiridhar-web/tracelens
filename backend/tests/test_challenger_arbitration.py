import json
from datetime import datetime
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import httpx
import pytest
from pydantic import SecretStr, ValidationError

from backend.services import investigation as investigation_service
from backend.services.architecture import ArchitectureScope
from backend.services.verifier import _evidence_freshness


def _evidence(identifier, source_ref, *, authority="authoritative", provider="fixture"):
    return {
        "id": identifier, "source_ref": source_ref, "authority": authority,
        "provider": provider, "source_kind": "provider", "type": "configuration",
        "observed_at": "2026-12-17T10:00:00+00:00",
        "verified_at": "2026-12-17T10:01:00+00:00",
        "recorded_at": "2026-12-17T10:02:00+00:00",
        "component_id": "component", "incident_id": "incident",
        "environment": "production", "region": None,
        "source_metadata": {"provider_connected": True, "source_identity": provider},
        "payload": {"state": "observed"},
    }


def _settings():
    return SimpleNamespace(groq_api_key=SecretStr("mock-token"), groq_base_url="https://mock.invalid")


def _http_response(payload):
    return SimpleNamespace(
        raise_for_status=lambda: None,
        json=lambda: {"choices": [{"message": {"content": json.dumps(payload)}}]},
    )


def _blind_result(alternative=None):
    return {"status": "completed", "assessment": "Independent evidence review.",
            "alternative_hypothesis": alternative}


def _falsification_result(**overrides):
    return {
        "status": "completed", "summary": "Claims reviewed against the catalogue.",
        "unsupported_claims": [], "contradictions": [], "missing_critical_evidence": [],
        "alternative_survives": False, "alternative_evidence_ids": [], **overrides,
    }


def _arbitration_state(evidence, *, blind=None, falsification=None, lead_evidence="evidence-lead"):
    lead_ids = lead_evidence if isinstance(lead_evidence, list) else [lead_evidence]
    return {
        "facts": {"evidence": evidence, "telemetry_refs": [],
                  "component": {"id": "component"}, "incident": {"id": "incident"},
                  "environment": "production", "region": None},
        "architecture_known_at": datetime.fromisoformat("2026-12-18T10:00:00+00:00"),
        "lead_findings": {
            "status": "model_generated",
            "root_cause_claims": [{"claim": "Lead root cause", "explanation": "Supported by a record.",
                                   "evidence_ids": lead_ids, "telemetry_refs": []}],
            "proposed_remediation": "Bound the connection pool.",
            "proposed_remediation_evidence_ids": lead_ids,
        },
        "challenger_blind": blind or _blind_result(),
        "challenger_falsification": falsification or _falsification_result(),
        "report": {"summary": "Investigation summary."},
    }


def test_blind_challenger_prompt_excludes_lead_conclusions(monkeypatch):
    evidence_id = str(uuid4())
    prompt_calls = []
    monkeypatch.setattr(investigation_service, "get_settings", _settings)
    monkeypatch.setattr(investigation_service.httpx, "post", lambda *args, **kwargs: (
        prompt_calls.append(kwargs) or _http_response({
            "assessment": "Independent evidence review.", "alternative_hypothesis": None,
        })
    ))
    state = {
        "facts": {
            "incident": {"id": "incident", "title": "Connection pressure"},
            "component": {"id": "component", "name": "orders"},
            "architecture": {"status": "historical", "valid_time": "2026-12-17T09:00:00Z"},
            "architecture_events": [], "evidence": [_evidence(evidence_id, "source://one")],
            "telemetry_refs": ["prometheus:requests"],
            "telemetry": {"sources": {"prometheus": {"status": "connected", "metrics": [
                {"name": "requests", "result": [{"values": [[1, "4"]]}]},
            ]}}},
        },
        "lead_findings": {"root_cause_claims": [{"claim": "LEAD_PRIVATE_CONCLUSION"}]},
        "report": {"summary": "LEAD_PRIVATE_SUMMARY"},
    }

    result = investigation_service._challenger_blind(state)

    request_text = prompt_calls[0]["json"]["messages"][1]["content"]
    assert "LEAD_PRIVATE_CONCLUSION" not in request_text
    assert "LEAD_PRIVATE_SUMMARY" not in request_text
    assert evidence_id in request_text
    assert "prometheus:requests" in request_text
    assert json.loads(request_text)["telemetry"] == investigation_service._model_facts(state["facts"])["telemetry"]
    assert result["challenger_blind"]["status"] == "completed"


def test_lead_and_blind_receive_same_advisory_memory_snapshot_without_lead_leak(monkeypatch):
    evidence_id = str(uuid4())
    memory = {
        "id": str(uuid4()), "document_id": str(uuid4()), "retrieval_source": "postgresql",
        "organization_id": str(uuid4()), "project_id": str(uuid4()),
        "incident_id": str(uuid4()), "sharing_scope": "project", "memory_version": 2,
        "confirmed_at": "2026-12-17T00:00:00+00:00",
        "source_investigation_run_id": str(uuid4()),
        "architecture_context": {"status": "historical", "valid_time": "valid", "known_at": "known"},
        "text": "Earlier pool issue was corrected.",
        "trust_classification": "confirmed_production_incident_outcome", "advisory_only": True,
    }
    captured = []
    monkeypatch.setattr(investigation_service, "get_settings", _settings)
    monkeypatch.setattr(investigation_service, "recall_memory_context",
                        lambda *_args: ([memory], "postgresql_only"))

    def respond(*_args, **kwargs):
        captured.append(kwargs["json"])
        if len(captured) == 1:
            return _http_response({
                "summary": "Lead summary.", "hypotheses": [{
                    "title": "Pool issue", "rationale": "Current evidence indicates pressure.",
                    "evidence_ids": [evidence_id],
                }],
                "root_cause_claims": [{"claim": "LEAD_PRIVATE_ROOT_CAUSE",
                                        "explanation": "Lead-only explanation.",
                                        "evidence_ids": [evidence_id]}],
                "proposed_remediation": "LEAD_PRIVATE_REMEDIATION",
                "proposed_remediation_evidence_ids": [evidence_id],
            })
        return _http_response({"assessment": "Blind review.", "alternative_hypothesis": None})

    monkeypatch.setattr(investigation_service.httpx, "post", respond)
    facts = {
        "incident": {"id": "incident", "title": "Connection pressure", "description": ""},
        "component": {"id": "component", "name": "orders"},
        "architecture": {"status": "historical", "valid_time": "2026-12-17T09:00:00Z"},
        "architecture_events": [], "evidence": [_evidence(evidence_id, "source://current")],
        "telemetry_refs": [], "telemetry": {"sources": {}},
        "environment": "production", "region": None,
    }
    state = {"facts": facts, "organization_id": uuid4(), "project_id": uuid4(),
             "db": object(), "query": "pool", "report": {}}
    lead = investigation_service._hypothesize(state)
    blind_state = {
        "facts": facts, "historical_memory_snapshot": lead["historical_memory_snapshot"],
        "lead_findings": lead["lead_findings"],
        "report": {"summary": "LEAD_PRIVATE_REPORT"},
    }
    blind = investigation_service._challenger_blind(blind_state)
    lead_payload = json.loads(captured[0]["messages"][1]["content"])
    blind_payload = json.loads(captured[1]["messages"][1]["content"])
    assert lead_payload["historical_memory"] == blind_payload["historical_memory"]
    assert lead_payload["historical_memory"]["records"] == [memory]
    assert "advisory" in lead_payload["historical_memory"]["notice"]
    assert "current telemetry or evidence" in lead_payload["historical_memory"]["notice"]
    serialized_blind = json.dumps(blind_payload)
    assert "LEAD_PRIVATE_ROOT_CAUSE" not in serialized_blind
    assert "LEAD_PRIVATE_REMEDIATION" not in serialized_blind
    assert "LEAD_PRIVATE_REPORT" not in serialized_blind
    assert blind["challenger_blind"]["status"] == "completed"
    assert evidence_id in blind_payload["evidence_catalogue"][0]["id"]
    assert memory["id"] not in {item["id"] for item in blind_payload["evidence_catalogue"]}


def test_memory_reference_cannot_satisfy_current_evidence_arbitration():
    evidence = [_evidence("real-evidence", "source://current")]
    memory_id = str(uuid4())
    state = _arbitration_state(evidence, blind=_blind_result())
    state["lead_findings"]["root_cause_claims"][0]["evidence_ids"] = [memory_id]
    state["lead_findings"]["proposed_remediation_evidence_ids"] = [memory_id]
    result = investigation_service._arbitrate(state)
    assert memory_id in result["arbitration"]["rejected_evidence_ids"]
    assert memory_id not in result["arbitration"]["validated_evidence_ids"]
    assert result["arbitration"]["outcome"] == "abstain_human_triage"


def test_production_collection_excludes_legacy_synthetic_before_model_context(monkeypatch):
    occurred = datetime.fromisoformat("2026-12-17T09:00:00+00:00")
    known_at = datetime.fromisoformat("2026-12-18T09:00:00+00:00")
    incident = SimpleNamespace(id=uuid4(), project_id=uuid4(), occurred_at=occurred,
                               title="Synthetic fixture test", description="")
    component = SimpleNamespace(id=uuid4(), project_id=incident.project_id,
                                external_id="svc:test", name="test", kind="service")
    trusted = _evidence("trusted", "source://verified", provider="provider")
    synthetic = _evidence("legacy-synthetic", "fixture://legacy", provider="fixture")
    synthetic["source_metadata"] = {
        "classification": "synthetic_adversarial_fixture", "provider_connected": False,
    }
    rows = []
    for item in (trusted, synthetic):
        rows.append(SimpleNamespace(
            id=item["id"],
            evidence_type=item["type"], provider=item["provider"], source_ref=item["source_ref"],
            authority=item["authority"], source_kind=item["source_kind"],
            observed_at=datetime.fromisoformat(item["observed_at"]),
            verified_at=datetime.fromisoformat(item["verified_at"]),
            recorded_at=datetime.fromisoformat(item["recorded_at"]), payload=item["payload"],
            component_id=component.id, incident_id=incident.id, environment="production", region=None,
            source_metadata=item["source_metadata"],
        ))
    db = SimpleNamespace(scalars=lambda *_args, **_kwargs: [])
    scalar_values = iter([incident, component, known_at])
    db.scalar = lambda *_args, **_kwargs: next(scalar_values)
    db.scalars = Mock(side_effect=[[], rows, []])
    db.get = lambda model, _id: component if model.__name__ == "Component" else incident
    snapshot = SimpleNamespace(
        valid_time=occurred, known_at=known_at, attributes={}, dependencies={}, conflicts={}, event_ids=[],
    )
    monkeypatch.setattr(investigation_service, "state_at", lambda *_args, **_kwargs: snapshot)
    monkeypatch.setattr(investigation_service, "query_component_telemetry", lambda **_kwargs: {"sources": {}})

    collected = investigation_service._collect({
        "db": db, "organization_id": uuid4(), "incident_id": incident.id,
        "project_id": incident.project_id, "component_id": component.id,
        "environment": "production", "region": None, "query": "",
    })

    assert [item["id"] for item in collected["facts"]["evidence"]] == ["trusted"]


def test_blind_schema_allows_at_most_one_alternative_hypothesis():
    with pytest.raises(ValidationError):
        investigation_service.ChallengerBlindOutput.model_validate({
            "assessment": "Two alternatives are not allowed.",
            "alternative_hypothesis": [{"claim": "A"}, {"claim": "B"}],
        })


def test_malformed_blind_response_is_unavailable_with_sanitized_diagnostics(monkeypatch, caplog):
    monkeypatch.setattr(investigation_service, "get_settings", _settings)
    monkeypatch.setattr(investigation_service.httpx, "post", lambda *_args, **_kwargs: (
        _http_response({"assessment": ["SECRET INCIDENT DETAIL"], "alternative_hypothesis": None})
    ))
    state = {"facts": {"incident": {}, "component": {}, "architecture": {},
                       "architecture_events": [], "evidence": [], "telemetry_refs": [],
                       "telemetry": {"sources": {}}}}

    result = investigation_service._challenger_blind(state)["challenger_blind"]

    assert result["status"] == "unavailable"
    assert "SECRET INCIDENT DETAIL" not in caplog.text
    assert "loc" in caplog.text and "string_type" in caplog.text


def test_falsification_stage_rejects_new_hypotheses(monkeypatch):
    lead = {"status": "model_generated", "root_cause_claims": [{"claim": "Lead claim"}]}
    blind = _blind_result({"claim": "Independent alternative", "explanation": "Other cause.",
                           "supporting_evidence_ids": [], "contradicting_evidence_ids": []})
    state = {"facts": {"incident": {}, "component": {}, "architecture": {},
                        "architecture_events": [], "evidence": [], "telemetry_refs": [],
                        "telemetry": {"sources": {}}},
             "lead_findings": lead, "challenger_blind": blind}
    monkeypatch.setattr(investigation_service, "get_settings", _settings)
    monkeypatch.setattr(investigation_service.httpx, "post", lambda *_args, **_kwargs: _http_response(
        {key: value for key, value in _falsification_result(
            new_hypotheses=[{"claim": "Injected new hypothesis"}]
        ).items() if key != "status"}
    ))

    result = investigation_service._challenger_falsify(state)["challenger_falsification"]

    assert result["status"] == "unavailable"
    assert "new_hypotheses" not in result


def test_falsification_request_declares_json_for_json_object_mode(monkeypatch):
    requests = []
    monkeypatch.setattr(investigation_service, "get_settings", _settings)
    monkeypatch.setattr(investigation_service.httpx, "post", lambda *args, **kwargs: (
        requests.append(kwargs["json"]) or _http_response({
            key: value for key, value in _falsification_result().items() if key != "status"
        })
    ))
    state = {
        "facts": {"incident": {}, "component": {}, "architecture": {},
                  "architecture_events": [], "evidence": [], "telemetry_refs": [],
                  "telemetry": {"sources": {}}},
        "lead_findings": {"status": "model_generated", "root_cause_claims": [
            {"claim": "Lead claim", "evidence_ids": ["evidence-1"]},
        ]},
        "challenger_blind": _blind_result(),
        "historical_memory_snapshot": json.dumps({"classification": "historical_advisory_operational_memory"}),
    }

    result = investigation_service._challenger_falsify(state)["challenger_falsification"]

    request = requests[0]
    assert request["response_format"] == {"type": "json_object"}
    assert [message["role"] for message in request["messages"]] == ["system", "user"]
    assert "json" in request["messages"][0]["content"].lower()
    assert "contradictions (array of finding objects)" in request["messages"][0]["content"]
    assert "alternative_survives (boolean)" in request["messages"][0]["content"]
    assert "Lead claim" in request["messages"][1]["content"]
    assert "historical_memory" not in request["messages"][1]["content"]
    assert result["status"] == "completed"


def test_malformed_falsification_types_remain_unavailable(monkeypatch):
    malformed = {
        key: value for key, value in _falsification_result().items() if key != "status"
    }
    malformed.update({
        "unsupported_claims": ["not a finding object"],
        "contradictions": {"subject": "wrong container"},
        "alternative_survives": [],
    })
    monkeypatch.setattr(investigation_service, "get_settings", _settings)
    monkeypatch.setattr(investigation_service.httpx, "post", lambda *_args, **_kwargs: (
        _http_response(malformed)
    ))
    state = {
        "facts": {"incident": {}, "component": {}, "architecture": {},
                  "architecture_events": [], "evidence": [], "telemetry_refs": [],
                  "telemetry": {"sources": {}}},
        "lead_findings": {"status": "model_generated", "root_cause_claims": []},
        "challenger_blind": _blind_result(),
    }

    result = investigation_service._challenger_falsify(state)["challenger_falsification"]

    assert result == {"status": "unavailable"}


def test_falsification_provider_failure_remains_unavailable_and_abstains(monkeypatch):
    monkeypatch.setattr(investigation_service, "get_settings", _settings)

    def fail_request(*_args, **_kwargs):
        raise httpx.ConnectError("synthetic provider outage")

    monkeypatch.setattr(investigation_service.httpx, "post", fail_request)
    state = {
        "facts": {"incident": {}, "component": {}, "architecture": {},
                  "architecture_events": [], "evidence": [], "telemetry_refs": [],
                  "telemetry": {"sources": {}}},
        "lead_findings": {"status": "model_generated", "root_cause_claims": []},
        "challenger_blind": _blind_result(),
    }

    failed = investigation_service._challenger_falsify(state)["challenger_falsification"]
    arbitration = investigation_service._arbitrate(_arbitration_state(
        [_evidence("evidence-lead", "source://lead")],
        blind=_blind_result(), falsification=failed,
    ))["arbitration"]

    assert failed["status"] == "unavailable"
    assert arbitration["outcome"] == "abstain_human_triage"


def test_fabricated_evidence_references_are_rejected_and_do_not_overturn_lead():
    evidence = [_evidence("evidence-lead", "source://lead")]
    blind = _blind_result({
        "claim": "Fabricated alternative", "explanation": "Claims an inaccessible source.",
        "supporting_evidence_ids": ["fabricated-id", "other-project-evidence"],
        "contradicting_evidence_ids": [],
    })
    falsification = _falsification_result(
        alternative_survives=True,
        alternative_evidence_ids=["fabricated-id", "other-project-evidence"],
    )

    result = investigation_service._arbitrate(_arbitration_state(
        evidence, blind=blind, falsification=falsification,
    ))["arbitration"]

    assert result["outcome"] == "lead_supported"
    assert result["rejected_evidence_ids"] == ["fabricated-id", "other-project-evidence"]
    assert result["validated_evidence_ids"] == ["evidence-lead"]


@pytest.mark.parametrize("objection,evidence_ids", [
    ("pool-size", ["pool-change", "pool-metrics"]),
    ("dns", ["dns-tracing", "dns-resolver"]),
])
def test_tl0037_lead_supporting_pool_and_dns_objections_do_not_contest(objection, evidence_ids):
    evidence = [_evidence(identifier, f"source://{identifier}") for identifier in evidence_ids]
    finding = {"claim_index": 0, "subject": objection,
               "explanation": "The cited evidence was misinterpreted as a challenge.",
               "evidence_ids": evidence_ids, "severity": "hard"}
    result = investigation_service._arbitrate(_arbitration_state(
        evidence, lead_evidence=evidence_ids,
        falsification=_falsification_result(unsupported_claims=[finding], contradictions=[finding]),
    ))

    assert result["arbitration"]["outcome"] == "lead_supported"
    assert result["challenger_falsification"]["contradictions"][0]["decision_status"] == "advisory"


def test_unrelated_authoritative_citation_alone_is_advisory():
    evidence = [_evidence("evidence-lead", "source://lead"),
                _evidence("unrelated", "source://unrelated")]
    result = investigation_service._arbitrate(_arbitration_state(
        evidence, falsification=_falsification_result(contradictions=[{
            "claim_index": 0, "subject": "Lead root cause", "explanation": "Unrelated fact.",
            "evidence_ids": ["unrelated"], "severity": "hard",
        }]),
    ))

    assert result["arbitration"]["outcome"] == "lead_supported"
    assert result["challenger_falsification"]["contradictions"][0]["decision_status"] == "advisory"


def test_architecture_event_ids_are_not_evidence_ids():
    result = investigation_service._arbitrate(_arbitration_state(
        [_evidence("evidence-lead", "source://lead")],
        falsification=_falsification_result(contradictions=[{
            "claim_index": 0, "subject": "Lead root cause", "explanation": "Event cited as evidence.",
            "evidence_ids": ["architecture-event-id"], "severity": "hard",
        }]),
    ))

    finding = result["challenger_falsification"]["contradictions"][0]
    assert finding["evidence_ids"] == []
    assert finding["rejected_evidence_ids"] == ["architecture-event-id"]
    assert result["arbitration"]["outcome"] == "lead_supported"


def test_missing_remediation_candidates_are_reported_as_skipped():
    state = {
        "architecture_status": "historical", "candidates": [], "report": {},
        "organization_id": str(uuid4()), "project_id": str(uuid4()),
        "incident_id": str(uuid4()),
        "component_id": "component", "environment": "production", "region": None,
        "facts": {"architecture": {"status": "historical", "valid_time": "2026-12-17T10:00:00+00:00",
                                    "attributes": {}, "dependencies": [], "conflicts": {}, "event_ids": [],
                                    "known_at": "2026-12-18T10:00:00+00:00"},
                  "incident": {"occurred_at": "2026-12-17T10:00:00+00:00", "title": "Synthetic"},
                  "evidence": [], "telemetry_refs": [], "architecture_events": [], "telemetry": {}},
        "architecture_known_at": datetime.fromisoformat("2026-12-18T10:00:00+00:00"),
    }

    result = investigation_service._verify(state)["report"]

    assert result["verification"] == []
    assert result["verification_status"] == "skipped_no_candidate"
    assert "verification was skipped" in result["timeline"][-1]["description"].lower()


def test_strong_independent_alternative_requires_contested_human_triage():
    evidence = [
        _evidence("evidence-lead", "source://lead"),
        _evidence("alt-one", "source://provider-one", provider="provider-one"),
        _evidence("alt-two", "source://provider-two", provider="provider-two"),
    ]
    blind = _blind_result({
        "claim": "Independent pool exhaustion cause", "explanation": "Two independent records support it.",
        "supporting_evidence_ids": ["alt-one", "alt-two"], "contradicting_evidence_ids": [],
    })
    falsification = _falsification_result(
        alternative_survives=True, alternative_evidence_ids=["alt-one", "alt-two"],
    )

    result = investigation_service._arbitrate(_arbitration_state(
        evidence, blind=blind, falsification=falsification,
    ))["arbitration"]

    assert result["outcome"] == "contested_human_triage"
    assert result["human_triage_required"] is True


def test_two_independent_contradictory_sources_can_trigger_human_triage():
    evidence = [
        _evidence("evidence-lead", "source://lead", provider="lead-source"),
        _evidence("contradiction-one", "ref://one", provider="authority-one"),
        _evidence("contradiction-two", "ref://two", provider="authority-two"),
    ]
    result = investigation_service._arbitrate(_arbitration_state(
        evidence, falsification=_falsification_result(contradictions=[{
            "claim_index": 0, "subject": "Lead root cause", "explanation": "Two independent verified records contradict the claim.",
            "evidence_ids": ["contradiction-one", "contradiction-two"], "severity": "hard",
        }]),
    ))
    assert result["arbitration"]["outcome"] == "contested_human_triage"
    assert result["challenger_falsification"]["contradictions"][0]["decision_status"] == "requires_human_triage"


def test_duplicate_records_from_one_source_do_not_count_as_independent_alternative():
    evidence = [_evidence("evidence-lead", "source://lead"),
                _evidence("alt-one", "source://same-source"),
                _evidence("alt-copy", "source://same-source")]
    blind = _blind_result({
        "claim": "Alternative", "explanation": "Duplicated source records.",
        "supporting_evidence_ids": ["alt-one", "alt-copy"], "contradicting_evidence_ids": [],
    })
    result = investigation_service._arbitrate(_arbitration_state(
        evidence, blind=blind,
        falsification=_falsification_result(alternative_survives=True,
                                            alternative_evidence_ids=["alt-one", "alt-copy"]),
    ))["arbitration"]

    assert result["outcome"] == "lead_supported"


def test_synthetic_disconnected_provider_fixture_is_not_trusted_for_arbitration():
    evidence = [_evidence("evidence-lead", "source://lead"),
                _evidence("alt-one", "source://provider-one", provider="one"),
                _evidence("alt-two", "source://provider-two", provider="two")]
    for row in evidence[1:]:
        row["source_metadata"] = {
            "classification": "synthetic_adversarial_fixture", "provider_connected": False,
        }
    blind = _blind_result({
        "claim": "Synthetic alternative", "explanation": "Fixture-only provider evidence.",
        "supporting_evidence_ids": ["alt-one", "alt-two"], "contradicting_evidence_ids": [],
    })
    result = investigation_service._arbitrate(_arbitration_state(
        evidence, blind=blind,
        falsification=_falsification_result(alternative_survives=True,
                                            alternative_evidence_ids=["alt-one", "alt-two"]),
    ))["arbitration"]

    assert result["outcome"] == "lead_supported"


def test_missing_provider_connection_metadata_is_not_assumed_true():
    evidence = [_evidence("evidence-lead", "source://lead")]
    evidence[0]["source_metadata"] = {}
    result = investigation_service._arbitrate(_arbitration_state(evidence))
    assert result["arbitration"]["outcome"] == "abstain_human_triage"
    assert result["arbitration"]["validated_evidence_ids"] == []


def test_synthetic_disconnected_provider_fixture_is_not_trusted_by_verifier():
    row = SimpleNamespace(
        source_metadata={"classification": "synthetic_demo_fixture", "provider_connected": False},
        environment="production", region=None,
        recorded_at=datetime.fromisoformat("2026-12-17T10:01:00+00:00"),
        observed_at=datetime.fromisoformat("2026-12-17T10:00:00+00:00"),
        source_kind="provider", authority="authoritative",
        verified_at=datetime.fromisoformat("2026-12-17T10:01:00+00:00"),
    )

    state, reason = _evidence_freshness(
        row, scope=ArchitectureScope("production", None),
        known_at=datetime.fromisoformat("2026-12-18T10:00:00+00:00"),
        evaluated_at=datetime.fromisoformat("2026-12-18T10:00:00+00:00"), ttl_seconds=3600,
    )

    assert state == "unknown"
    assert reason == "evidence_not_authoritative"


def test_unsupported_objections_without_evidence_do_not_overturn_lead():
    evidence = [_evidence("evidence-lead", "source://lead")]
    falsification = _falsification_result(unsupported_claims=[{
        "subject": "Lead claim", "explanation": "Unsupported objection without a source.",
        "evidence_ids": [], "severity": "potential",
    }])

    result = investigation_service._arbitrate(_arbitration_state(
        evidence, falsification=falsification,
    ))["arbitration"]

    assert result["outcome"] == "lead_supported"


def test_hard_authoritative_contradiction_requires_contested_review():
    evidence = [_evidence("evidence-lead", "source://lead", provider="lead-source"),
                _evidence("hard-ref", "source://contradiction-one", provider="authority-one"),
                _evidence("hard-ref-two", "source://contradiction-two", provider="authority-two")]
    falsification = _falsification_result(contradictions=[{
        "claim_index": 0, "subject": "Lead root cause", "explanation": "Directly contradicted by provider evidence.",
        "evidence_ids": ["hard-ref", "hard-ref-two"], "severity": "hard",
    }])

    result = investigation_service._arbitrate(_arbitration_state(
        evidence, falsification=falsification,
    ))["arbitration"]

    assert result["outcome"] == "contested_human_triage"


def test_unsupported_claim_with_lead_support_does_not_contest_even_with_citations():
    evidence = [_evidence("evidence-lead", "source://lead"),
                _evidence("evidence-copy", "source://lead")]
    result = investigation_service._arbitrate(_arbitration_state(
        evidence, lead_evidence=["evidence-lead", "evidence-copy"],
        falsification=_falsification_result(unsupported_claims=[{
            "claim_index": 0, "subject": "Lead root cause", "explanation": "Unsupported assertion.",
            "evidence_ids": ["evidence-lead", "evidence-copy"], "severity": "potential",
        }]),
    ))["arbitration"]

    assert result["outcome"] == "lead_supported"


def test_critical_evidence_gap_preserves_safe_abstention():
    evidence = [_evidence("evidence-lead", "source://lead"), _evidence("gap-ref", "source://gap")]
    falsification = _falsification_result(missing_critical_evidence=[{
        "subject": "Database deployment state", "explanation": "Required state remains unresolved.",
        "evidence_ids": ["gap-ref"], "severity": "potential",
    }])

    result = investigation_service._arbitrate(_arbitration_state(
        evidence, falsification=falsification,
    ))["arbitration"]

    assert result["outcome"] == "abstain_human_triage"
    assert result["reason_codes"] == ["critical_evidence_missing"]
