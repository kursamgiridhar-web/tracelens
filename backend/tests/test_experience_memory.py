from datetime import datetime, timezone
from types import SimpleNamespace
from uuid import uuid4

import pytest
from pydantic import SecretStr

from backend.services import experience_memory


def test_hindsight_retention_uses_stable_document_id_for_retry(monkeypatch) -> None:
    organization_id = uuid4()
    outcome_id = uuid4()
    requests = []

    class Response:
        def raise_for_status(self):
            return None

        def json(self):
            return {"items": [{"id": "memory-id"}]}

    class Client:
        def __init__(self, timeout):
            assert timeout == 8.0

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def put(self, url, **kwargs):
            requests.append(("put", url, kwargs))
            return Response()

        def post(self, url, **kwargs):
            requests.append(("post", url, kwargs))
            return Response()

    monkeypatch.setattr(experience_memory, "get_settings", lambda: SimpleNamespace(
        hindsight_api_key=SecretStr("hsk-test-only"), hindsight_base_url="https://memory.example/"))
    monkeypatch.setattr(experience_memory.httpx, "Client", Client)

    project_id, incident_id, component_id, source_run_id = uuid4(), uuid4(), uuid4(), uuid4()
    assert experience_memory.retain_outcome(
        organization_id, "confirmed outcome", outcome_id, project_id=project_id,
        incident_id=incident_id, confirmed_at=datetime(2026, 12, 18, tzinfo=timezone.utc),
        component_id=component_id, memory_version=1,
        source_investigation_run_id=source_run_id,
    ) == "memory-id"
    retain_call = requests[-1]
    assert retain_call[1].endswith(f"org-{organization_id}/memories")
    item = retain_call[2]["json"]["items"][0]
    assert item["content"] == "confirmed outcome"
    assert item["document_id"] == str(outcome_id)
    assert item["tags"] == [f"project:{project_id}"]
    assert item["metadata"] == {
        "organization_id": str(organization_id), "project_id": str(project_id),
        "incident_id": str(incident_id), "source_document_id": str(outcome_id),
        "memory_document_id": str(outcome_id),
        "component_id": str(component_id),
        "confirmed_at": "2026-12-18T00:00:00+00:00",
        "trust_classification": "confirmed_production_incident_outcome", "sharing_scope": "project",
        "memory_version": 1, "source_investigation_run_id": str(source_run_id),
    }
    assert item["timestamp"] == "2026-12-18T00:00:00+00:00"
    assert experience_memory.retain_outcome(
        organization_id, "corrected outcome", experience_memory.memory_document_id(outcome_id, 2),
        project_id=project_id, incident_id=incident_id,
        confirmed_at=datetime(2026, 12, 18, tzinfo=timezone.utc), component_id=component_id,
        memory_version=2, source_investigation_run_id=source_run_id,
        canonical_outcome_id=outcome_id,
    ) == "memory-id"
    corrected_item = requests[-1][2]["json"]["items"][0]
    assert corrected_item["document_id"] == f"{outcome_id}:v2"
    assert corrected_item["metadata"]["source_document_id"] == str(outcome_id)
    assert corrected_item["metadata"]["memory_document_id"] == f"{outcome_id}:v2"


def test_hindsight_retention_refuses_missing_credential(monkeypatch) -> None:
    monkeypatch.setattr(experience_memory, "get_settings", lambda: SimpleNamespace(
        hindsight_api_key=None, hindsight_base_url="https://memory.example"))
    try:
        experience_memory.retain_outcome(
            uuid4(), "confirmed outcome", project_id=uuid4(), incident_id=uuid4(),
            confirmed_at=datetime.now(timezone.utc),
        )
    except RuntimeError as exc:
        assert "not configured" in str(exc)
    else:
        raise AssertionError("retention must fail explicitly without credentials")


def test_hindsight_candidate_requires_authoritative_version_and_sharing_scope():
    organization_id, project_id = uuid4(), uuid4()
    incident_id, component_id, source_run_id = uuid4(), uuid4(), uuid4()
    confirmed_at = datetime(2026, 12, 18, tzinfo=timezone.utc)
    outcome = SimpleNamespace(
        id=uuid4(), organization_id=organization_id, project_id=project_id,
        incident_id=incident_id, component_id=component_id, memory_scope="project",
        confirmed_at=confirmed_at, current_approved_memory_version=2,
    )
    version = SimpleNamespace(
        version=2, review_status="approved", organization_id=organization_id,
        project_id=project_id, source_investigation_run_id=source_run_id,
        snapshot={"architecture_context": {"status": "unknown"}},
    )
    metadata = {
        "organization_id": str(organization_id), "project_id": str(project_id),
        "incident_id": str(incident_id), "component_id": str(component_id),
        "sharing_scope": "project", "trust_classification": "confirmed_production_incident_outcome",
        "memory_document_id": experience_memory.memory_document_id(outcome.id, 2),
        "memory_version": 2, "source_investigation_run_id": str(source_run_id),
        "confirmed_at": confirmed_at.isoformat(),
    }
    candidate = {"metadata": metadata, "tags": [f"project:{project_id}"]}
    assert experience_memory._candidate_matches_authoritative(candidate, outcome, version, project_id, 2)
    assert not experience_memory._candidate_matches_authoritative(candidate, outcome, version, project_id, 1)
    assert not experience_memory._candidate_matches_authoritative(
        {"metadata": {**metadata, "memory_version": None}, "tags": candidate["tags"]},
        outcome, version, project_id, 2,
    )
    assert not experience_memory._candidate_matches_authoritative(
        {"metadata": {**metadata, "memory_document_id": str(outcome.id)}, "tags": candidate["tags"]},
        outcome, version, project_id, 2,
    )
    legacy_v1 = {key: value for key, value in metadata.items() if key != "memory_document_id"}
    legacy_v1["memory_version"] = 1
    assert not experience_memory._candidate_matches_authoritative(
        {"metadata": legacy_v1, "tags": candidate["tags"]}, outcome, version, project_id, 1,
    )
    assert not experience_memory._candidate_matches_authoritative(
        {"metadata": {**metadata, "project_id": str(uuid4())}, "tags": candidate["tags"]},
        outcome, version, project_id, 2,
    )
    assert not experience_memory._candidate_matches_authoritative(
        {"metadata": metadata, "tags": ["scope:organization"]}, outcome, version, project_id, 2,
    )


@pytest.mark.parametrize("value", [0, -1, None, "2", True, 1.5])
def test_hindsight_candidate_rejects_invalid_version_argument(value):
    outcome_id = uuid4()
    outcome = SimpleNamespace(id=outcome_id)
    version = SimpleNamespace()
    assert not experience_memory._candidate_matches_authoritative(
        {"metadata": {}, "tags": []}, outcome, version, uuid4(), value,
    )


def test_hindsight_candidate_rejects_boolean_version_metadata():
    outcome = SimpleNamespace(id=uuid4())
    version = SimpleNamespace()
    assert not experience_memory._candidate_matches_authoritative(
        {"metadata": {"memory_version": True}, "tags": []}, outcome, version, uuid4(), 1,
    )


def test_hindsight_candidate_rejects_missing_or_malformed_version_metadata(monkeypatch):
    # The recall parser must discard malformed provider metadata before any DB
    # hydration or document-ID construction can raise.
    source_id = str(uuid4())
    for metadata in ({"source_document_id": source_id},
                     {"source_document_id": source_id, "memory_version": "2"},
                     {"source_document_id": source_id, "memory_version": True},
                     {"source_document_id": source_id, "memory_version": 0},
                     {"source_document_id": source_id, "memory_version": -2}):
        monkeypatch.setattr(experience_memory, "_hindsight_candidates", lambda *_args, _metadata=metadata, **_kwargs: [
            {"metadata": _metadata, "tags": []},
        ])
        assert experience_memory.recall_experiences(object(), uuid4(), uuid4(), "test") == []


def test_memory_entry_uses_canonical_snapshot_and_marks_postgres_source():
    outcome = SimpleNamespace(
        id=uuid4(), organization_id=uuid4(), project_id=uuid4(), incident_id=uuid4(),
        component_id=uuid4(), memory_scope="project",
        confirmed_at=datetime(2026, 12, 18, tzinfo=timezone.utc), current_approved_memory_version=3,
    )
    version = SimpleNamespace(
        version=3, source_investigation_run_id=uuid4(), review_status="approved",
        organization_id=outcome.organization_id, project_id=outcome.project_id,
        snapshot={"root_cause": "Canonical root cause", "remediation": "Canonical remediation",
                  "outcome": "Canonical outcome", "lessons": "Canonical lesson",
                  "architecture_context": {"status": "historical", "valid_time": "valid",
                                            "known_at": "known"}},
    )
    item = experience_memory._memory_entry(outcome, version, source="postgresql")
    assert item["retrieval_source"] == "postgresql"
    assert item["memory_version"] == 3
    assert item["source_investigation_run_id"] == str(version.source_investigation_run_id)
    assert item["architecture_context"] == {
        "status": "historical", "reason": None, "valid_time": "valid", "known_at": "known",
    }
    assert "Canonical root cause" in item["text"]
    assert item["advisory_only"] is True


def test_recall_memory_context_deduplicates_and_reports_source_mix(monkeypatch):
    outcome_id = str(uuid4())
    local = [
        {"id": outcome_id, "memory_version": 1, "retrieval_source": "postgresql"},
        {"id": str(uuid4()), "memory_version": 1, "retrieval_source": "postgresql"},
    ]
    remote = [
        {"id": outcome_id, "memory_version": 1, "retrieval_source": "hindsight"},
        {"id": str(uuid4()), "memory_version": 1, "retrieval_source": "hindsight"},
    ]
    monkeypatch.setattr(experience_memory, "recall_local_experiences", lambda *_args: local)
    monkeypatch.setattr(experience_memory, "recall_experiences", lambda *_args: remote)
    memories, status = experience_memory.recall_memory_context(
        object(), uuid4(), uuid4(), "query", hindsight_configured=True,
    )
    assert status == "mixed_sources"
    assert len(memories) == 3
    assert [item["retrieval_source"] for item in memories] == [
        "hindsight", "hindsight", "postgresql",
    ]


def test_hindsight_recall_hydrates_canonical_snapshot_after_version_mapping(monkeypatch):
    organization_id, project_id, outcome_id = uuid4(), uuid4(), uuid4()
    incident_id, component_id, run_id = uuid4(), uuid4(), uuid4()
    confirmed_at = datetime(2026, 12, 18, tzinfo=timezone.utc)
    outcome = SimpleNamespace(
        id=outcome_id, organization_id=organization_id, project_id=project_id,
        incident_id=incident_id, component_id=component_id, memory_scope="project",
        confirmed_at=confirmed_at, current_approved_memory_version=4,
    )
    version = SimpleNamespace(
        version=4, review_status="approved", organization_id=organization_id,
        project_id=project_id, source_investigation_run_id=run_id,
        snapshot={"root_cause": "canonical current cause", "remediation": "canonical action",
                  "outcome": "canonical outcome", "lessons": "canonical lesson",
                  "architecture_context": {"status": "historical", "valid_time": "v", "known_at": "k"}},
    )
    metadata = {
        "organization_id": str(organization_id), "project_id": str(project_id),
        "incident_id": str(incident_id), "component_id": str(component_id),
        "source_document_id": str(outcome_id), "sharing_scope": "project",
        "memory_document_id": experience_memory.memory_document_id(outcome_id, 4),
        "memory_version": 4, "source_investigation_run_id": str(run_id),
        "confirmed_at": confirmed_at.isoformat(),
        "trust_classification": "confirmed_production_incident_outcome",
    }
    monkeypatch.setattr(experience_memory, "_hindsight_candidates", lambda *_args, **_kwargs: [{
        "provider_document_id": "provider-doc", "metadata": metadata,
        "tags": [f"project:{project_id}"], "text": "stale provider content",
    }])
    monkeypatch.setattr(experience_memory, "_approved_memory_rows",
                        lambda *_args, **_kwargs: [(outcome, version)])
    result = experience_memory.recall_experiences(object(), organization_id, project_id, "cause")
    assert result[0]["retrieval_source"] == "hindsight"
    assert result[0]["document_id"] == "provider-doc"
    assert "canonical current cause" in result[0]["text"]
    assert "stale provider content" not in result[0]["text"]
    assert result[0]["memory_version"] == 4


def test_version_specific_document_identity_is_stable_distinct_and_legacy_compatible():
    outcome_id = uuid4()
    assert experience_memory.memory_document_id(outcome_id, 1) == str(outcome_id)
    assert experience_memory.memory_document_id(outcome_id, 2) == f"{outcome_id}:v2"
    assert experience_memory.memory_document_id(outcome_id, 2) == experience_memory.memory_document_id(outcome_id, 2)
    assert experience_memory.memory_document_id(outcome_id, 2) != experience_memory.memory_document_id(outcome_id, 3)


def test_recall_api_status_and_source_are_explicit(monkeypatch):
    from backend import api as api_module
    from backend.schemas import MemoryRecallRequest

    project_id, organization_id = uuid4(), uuid4()
    user = SimpleNamespace(id=uuid4(), organization_id=organization_id)
    entry = {
        "id": uuid4(), "document_id": "doc", "retrieval_source": "postgresql",
        "organization_id": organization_id, "project_id": project_id,
        "incident_id": uuid4(), "sharing_scope": "project", "memory_version": 1,
        "confirmed_at": datetime.now(timezone.utc), "source_investigation_run_id": None,
        "architecture_context": {"status": "unknown", "reason": "missing",
                                  "valid_time": None, "known_at": None},
        "text": "advisory memory", "trust_classification": "confirmed_production_incident_outcome",
        "advisory_only": True,
    }
    monkeypatch.setattr(api_module, "require_project_role", lambda *_args: None)
    monkeypatch.setattr(api_module, "is_simulation_project", lambda *_args: False)
    monkeypatch.setattr(experience_memory, "recall_memory_context",
                        lambda *_args: ([entry], "hindsight_connected_postgresql_fallback"))
    response = api_module.recall_memory(
        MemoryRecallRequest(project_id=project_id, query="database"), user, object(),
    )
    assert response["status"] == "hindsight_connected_postgresql_fallback"
    assert response["memories"][0]["retrieval_source"] == "postgresql"


def test_local_approved_recall_query_requires_current_approved_version_and_job():
    statements = []

    class EmptyDB:
        def execute(self, statement):
            compiled = statement.compile()
            statements.append((str(compiled), compiled.params))
            return []

    experience_memory._approved_memory_rows(EmptyDB(), uuid4(), uuid4(), query="database")
    sql, params = statements[0]
    assert "incident_outcome_versions.version = incident_outcomes.current_approved_memory_version" in sql
    assert "incident_outcome_versions.review_status =" in sql
    assert "approved" in params.values()
    assert "reconciliation_required" in params.values()


def test_simulation_project_recall_is_blocked_before_local_or_hindsight_lookup(monkeypatch):
    import pytest

    from backend import api as api_module
    from backend.schemas import MemoryRecallRequest

    project_id = uuid4()
    user = SimpleNamespace(id=uuid4(), organization_id=uuid4())
    monkeypatch.setattr(api_module, "require_project_role", lambda *_args: None)
    monkeypatch.setattr(api_module, "is_simulation_project", lambda *_args: True)
    monkeypatch.setattr(experience_memory, "recall_memory_context",
                        lambda *_args, **_kwargs: pytest.fail("simulation memory recall must not run"))

    result = api_module.recall_memory(
        MemoryRecallRequest(project_id=project_id, query="synthetic incident"), user, object(),
    )
    assert result == {"status": "simulation_isolated", "memories": []}


def test_simulation_outcome_retry_is_rejected_before_external_retention(monkeypatch):
    import pytest
    from fastapi import HTTPException

    from backend import api as api_module

    outcome_id, organization_id, project_id = uuid4(), uuid4(), uuid4()
    user = SimpleNamespace(id=uuid4(), organization_id=organization_id)
    record = SimpleNamespace(id=outcome_id, organization_id=organization_id,
                             project_id=project_id, memory_status="pending")

    class DB:
        def scalar(self, _statement):
            return record

    monkeypatch.setattr(api_module, "require_project_role", lambda *_args: None)
    monkeypatch.setattr(api_module, "is_simulation_project", lambda *_args: True)
    with pytest.raises(HTTPException) as error:
        api_module.retry_outcome_retention(outcome_id, user, DB())
    assert error.value.status_code == 409


def test_hindsight_failure_keeps_investigation_memory_fallback_graceful(monkeypatch):
    import httpx
    local = [{"id": str(uuid4()), "memory_version": 1,
              "retrieval_source": "postgresql", "text": "confirmed local"}]
    monkeypatch.setattr(experience_memory, "recall_local_experiences", lambda *_args: local)
    monkeypatch.setattr(experience_memory, "recall_experiences",
                        lambda *_args: (_ for _ in ()).throw(httpx.ConnectError("unavailable")))
    result = experience_memory.recall_memory_context(
        object(), uuid4(), uuid4(), "database", hindsight_configured=True,
    )
    assert result == (local, "hindsight_unavailable_postgresql_fallback")
