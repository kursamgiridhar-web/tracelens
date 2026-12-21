from __future__ import annotations

import importlib.util
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from uuid import UUID, uuid4

import httpx
import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory
from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

import backend.config
from backend import api as api_module
from backend import worker
from backend.models import (
    IncidentOutcome,
    IncidentOutcomeVersion,
    MemoryCorrectionProposal,
    MemoryRetentionJob,
    ProjectMembership,
    User,
)
from backend.schemas import (
    MemoryCorrectionDecision,
    MemoryCorrectionProposalCreate,
    MemoryRecallRequest,
)
from backend.security import hash_password
from backend.services import experience_memory


def test_memory_migration_is_a_single_additive_head_after_otlp():
    root = Path(__file__).resolve().parents[2]
    script = ScriptDirectory.from_config(Config(str(root / "alembic.ini")))
    prior = script.get_revision("cmem_20261220_01")
    current = script.get_revision("cmem_20261220_03")
    milestone5 = script.get_revision("cmem_20261221_01")
    assert prior.down_revision == "0012_otlp_project_credentials"
    assert current.down_revision == "cmem_20261220_02"
    assert milestone5.down_revision == "cmem_20261220_03"
    assert script.get_heads() == ["cmem_20261221_01"]
    assert script.get_current_head() == "cmem_20261221_01"


def test_integrity_trigger_correction_preserves_conditions_and_check_violation_code():
    path = Path(__file__).resolve().parents[2] / "migrations/versions/cmem_20261220_02.py"
    source = path.read_text()
    assert source.count("USING ERRCODE = '23514'") == 3
    assert "current outcome memory version must reference an approved version" in source
    assert "cannot supersede the current approved outcome memory version" in source
    assert "outcome memory version snapshots are immutable" in source
    assert "current_approved_memory_version = OLD.version" in source
    assert "NEW.review_status <> 'approved'" in source
    assert "IS DISTINCT FROM" in source


def test_memory_critic_migration_is_additive_and_preserves_snapshot_provenance():
    path = Path(__file__).resolve().parents[2] / "migrations/versions/cmem_20261220_03.py"
    source = path.read_text()
    assert 'down_revision = "cmem_20261220_02"' in source
    assert '"source_correction_proposal_id"' in source
    assert "trg_memory_correction_proposal_immutable" in source
    assert "trg_memory_critique_immutable" in source
    assert "source_investigation_run_id, NEW.source_correction_proposal_id" in source
    assert "USING ERRCODE = '23514'" in source


def test_conservative_legacy_retention_status_mapping():
    path = Path(__file__).resolve().parents[2] / "migrations/versions/cmem_20261220_01.py"
    spec = importlib.util.spec_from_file_location("cmem_migration_test", path)
    migration = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(migration)
    mapping = migration._legacy_status
    assert mapping("pending", None, eligible=True, scope_valid=True) == "queued"
    assert mapping("pending", None, eligible=False, scope_valid=True) == "skipped"
    assert mapping("retained", "memory-id", eligible=False, scope_valid=True) == "succeeded"
    assert mapping("retained", None, eligible=True, scope_valid=True) == "reconciliation_required"
    assert mapping("not_configured", None, eligible=False, scope_valid=True) == "blocked"
    assert mapping("failed", None, eligible=True, scope_valid=True) == "reconciliation_required"
    assert mapping("skipped", None, eligible=True, scope_valid=True) == "skipped"
    assert mapping(None, None, eligible=True, scope_valid=True) == "reconciliation_required"
    assert mapping("pending", None, eligible=True, scope_valid=False) == "reconciliation_required"


def test_memory_job_claim_requests_skip_locked_without_holding_a_provider_transaction():
    captured = []

    class EmptySession:
        def scalars(self, statement):
            captured.append(statement)
            return []

        def scalar(self, statement):
            captured.append(statement)

        def rollback(self):
            pass

    assert worker._claim_one_memory_job(EmptySession()) is None
    assert captured
    assert all(statement._for_update_arg.skip_locked for statement in captured)


def _create_outcome(client, monkeypatch):
    slug = f"memory-{uuid4().hex[:10]}"
    email = f"memory-{uuid4().hex[:8]}@example.com"
    assert client.post("/api/v1/auth/register", json={
        "organization_name": "Memory Outbox", "organization_slug": slug,
        "email": email, "password": "a-long-test-password-123",
    }).status_code == 201
    token = client.post("/api/v1/auth/login", json={
        "organization_slug": slug, "email": email,
        "password": "a-long-test-password-123",
    }).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    project = client.post("/api/v1/projects", headers=headers,
                          json={"name": "Orders", "slug": "orders"}).json()
    component = client.post("/api/v1/components", headers=headers, json={
        "project_id": project["id"], "external_id": "orders-api", "name": "orders-api",
        "kind": "service", "environment": "production",
    }).json()
    incident = client.post("/api/v1/incidents", headers=headers, json={
        "project_id": project["id"], "title": "Pool exhaustion",
    }).json()
    monkeypatch.setattr(backend.config, "get_settings", lambda: SimpleNamespace(hindsight_api_key=object()))
    response = client.post(f"/api/v1/incidents/{incident['id']}/resolve", headers=headers, json={
        "component_id": component["id"], "root_cause": "Pool exhaustion caused request failures",
        "remediation": "Set a bounded connection pool", "outcome": "Requests recovered",
        "lessons": "Verify connection limits before rollout",
    })
    assert response.status_code == 201, response.text
    return UUID(response.json()["id"]), headers


def test_outcome_version_and_job_are_created_with_stable_scope(postgres_api, monkeypatch):
    client, sessions = postgres_api
    outcome_id, _headers = _create_outcome(client, monkeypatch)
    with sessions() as db:
        outcome = db.get(IncidentOutcome, outcome_id)
        version = db.scalar(select(IncidentOutcomeVersion).where(
            IncidentOutcomeVersion.outcome_id == outcome_id,
        ))
        job = db.scalar(select(MemoryRetentionJob).where(
            MemoryRetentionJob.outcome_id == outcome_id,
        ))
        assert outcome.current_approved_memory_version == 1
        assert version.version == job.memory_version == 1
        assert version.review_status == "approved"
        assert version.source_investigation_run_id is None
        assert version.snapshot["architecture_context"]["status"] == "unknown"
        assert (version.organization_id, version.project_id) == (outcome.organization_id, outcome.project_id)
        assert (job.organization_id, job.project_id) == (outcome.organization_id, outcome.project_id)
        assert job.status == "queued"
        version.snapshot = {"tampered": True}
        with pytest.raises(IntegrityError):
            db.flush()
        db.rollback()


def test_current_approved_version_without_job_requires_reconciliation(postgres_api, monkeypatch):
    client, sessions = postgres_api
    outcome_id, headers = _create_outcome(client, monkeypatch)
    with sessions() as db:
        outcome = db.get(IncidentOutcome, outcome_id)
        db.add(IncidentOutcomeVersion(
            outcome_id=outcome_id, version=2,
            organization_id=outcome.organization_id, project_id=outcome.project_id,
            snapshot={"root_cause": "reviewed correction"}, review_status="approved",
            change_reason="future approved version fixture", actor_user_id=outcome.confirmed_by,
        ))
        db.flush()
        outcome.current_approved_memory_version = 2
        db.commit()
    response = client.get(f"/api/v1/outcomes/{outcome_id}", headers=headers)
    assert response.status_code == 200, response.text
    assert response.json()["current_approved_memory_version"] == 2
    assert response.json()["retention_status"] == "reconciliation_required"
    assert response.json()["memory_id"] is None


def test_memory_correction_approval_creates_one_version_job_and_preserves_history(postgres_api, monkeypatch):
    client, sessions = postgres_api
    outcome_id, headers = _create_outcome(client, monkeypatch)
    proposal_response = client.post(f"/api/v1/outcomes/{outcome_id}/correction-proposals", headers=headers,
        json={"base_version": 1, "root_cause": "Revised pool saturation cause",
              "change_reason": "A follow-up confirmed the pool saturation mechanism."})
    assert proposal_response.status_code == 201, proposal_response.text
    proposal_id = proposal_response.json()["id"]
    approved = client.post(f"/api/v1/memory-correction-proposals/{proposal_id}/approve", headers=headers,
                           json={"reason": "Reviewed the updated incident records."})
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "approved"
    assert approved.json()["resulting_version"] == 2
    assert approved.json()["retention_status"] == "queued"
    repeated = client.post(f"/api/v1/memory-correction-proposals/{proposal_id}/approve", headers=headers,
                           json={"reason": "Idempotent retry."})
    assert repeated.status_code == 200 and repeated.json()["resulting_version"] == 2
    history = client.get(f"/api/v1/outcomes/{outcome_id}/versions", headers=headers)
    assert history.status_code == 200, history.text
    versions = {item["memory_version"]: item for item in history.json()}
    assert len(versions) == 2
    assert versions[1]["review_status"] == "superseded" and not versions[1]["is_current"]
    assert versions[2]["review_status"] == "approved" and versions[2]["is_current"]
    assert versions[2]["source_correction_proposal_id"] == proposal_id
    assert versions[2]["snapshot"]["root_cause"] == "Revised pool saturation cause"
    with sessions() as db:
        assert db.scalar(select(MemoryRetentionJob.id).where(
            MemoryRetentionJob.outcome_id == outcome_id, MemoryRetentionJob.memory_version == 2,
        )) is not None
        assert len(list(db.scalars(select(IncidentOutcomeVersion).where(
            IncidentOutcomeVersion.outcome_id == outcome_id,
        )))) == 2
        assert db.get(IncidentOutcome, outcome_id).root_cause == "Revised pool saturation cause"
        current = db.scalar(select(IncidentOutcomeVersion).where(
            IncidentOutcomeVersion.outcome_id == outcome_id, IncidentOutcomeVersion.version == 2,
        ))
        current.snapshot = {"tampered": True}
        with pytest.raises(IntegrityError):
            db.flush()
        db.rollback()
        proposal_row = db.get(MemoryCorrectionProposal, UUID(proposal_id))
        proposal_row.proposed_snapshot = {"tampered": True}
        with pytest.raises(IntegrityError):
            db.flush()
        db.rollback()
        stale_claim = worker._claim_one_memory_job(db)
        assert stale_claim is not None
        stale_job = db.get(MemoryRetentionJob, stale_claim[0])
        assert stale_job.memory_version == 1
    worker.process_memory_job(
        *stale_claim, session_factory=sessions,
        retain=lambda *_args, **_kwargs: pytest.fail("superseded version reached Hindsight"),
    )
    with sessions() as db:
        stale_job = db.get(MemoryRetentionJob, stale_claim[0])
        assert stale_job.status == "reconciliation_required"
        assert stale_job.last_error_code == "approved_version_scope_mismatch"
        claimed = worker._claim_one_memory_job(db)
        assert claimed is not None
        current_job = db.get(MemoryRetentionJob, claimed[0])
        assert current_job.memory_version == 2
    assert claimed[0] is not None
    now = datetime(2026, 12, 20, tzinfo=timezone.utc)
    requested_document_ids = []

    def fail_provider(_organization, _content, document_id=None, **_kwargs):
        requested_document_ids.append(document_id)
        raise httpx.ConnectError("test provider unavailable")

    worker.process_memory_job(
        *claimed, session_factory=sessions, retain=fail_provider,
        now_fn=lambda: now, jitter_fn=lambda _low, _high: 0,
    )
    assert requested_document_ids == [experience_memory.memory_document_id(outcome_id, 2)]
    with sessions() as db:
        assert db.get(IncidentOutcome, outcome_id).current_approved_memory_version == 2
        job = db.get(MemoryRetentionJob, claimed[0])
        assert job.memory_version == 2 and job.status == "retry_wait"
        assert job.last_error_code == "provider_error"


def test_memory_correction_approval_requires_project_admin(postgres_api, monkeypatch):
    client, sessions = postgres_api
    outcome_id, headers = _create_outcome(client, monkeypatch)
    proposal_response = client.post(f"/api/v1/outcomes/{outcome_id}/correction-proposals", headers=headers,
        json={"base_version": 1, "lessons": "A reviewed lesson", "change_reason": "Clarification."})
    assert proposal_response.status_code == 201, proposal_response.text
    with sessions() as db:
        outcome = db.get(IncidentOutcome, outcome_id)
        engineer = User(
            organization_id=outcome.organization_id, email=f"memory-engineer-{uuid4().hex[:8]}@example.com",
            password_hash=hash_password("test-only-password"), role="member",
        )
        db.add(engineer)
        db.flush()
        db.add(ProjectMembership(
            organization_id=outcome.organization_id, project_id=outcome.project_id,
            user_id=engineer.id, role="engineer",
        ))
        db.commit()
        with pytest.raises(HTTPException) as denied:
            api_module.approve_memory_correction(
                UUID(proposal_response.json()["id"]),
                MemoryCorrectionDecision(reason="Not an admin."), engineer, db,
            )
        assert getattr(denied.value, "status_code", None) == 403
        db.rollback()


def test_shared_corrected_memory_is_recalled_cross_project_but_not_correctable_there(postgres_api, monkeypatch):
    client, sessions = postgres_api
    outcome_id, headers = _create_outcome(client, monkeypatch)
    proposal = client.post(f"/api/v1/outcomes/{outcome_id}/correction-proposals", headers=headers,
        json={"base_version": 1, "share_organization_wide": True,
              "change_reason": "The project admin explicitly approved organization sharing."})
    assert proposal.status_code == 201, proposal.text
    approval = client.post(f"/api/v1/memory-correction-proposals/{proposal.json()['id']}/approve",
                           headers=headers, json={"reason": "Explicit organization sharing approved."})
    assert approval.status_code == 200 and approval.json()["resulting_version"] == 2
    other_project = client.post("/api/v1/projects", headers=headers,
                                json={"name": "Other project", "slug": "other-project"}).json()
    with sessions() as db:
        outcome = db.get(IncidentOutcome, outcome_id)
        other_user = User(
            organization_id=outcome.organization_id, email=f"other-project-{uuid4().hex[:8]}@example.com",
            password_hash=hash_password("test-only-password"), role="member",
        )
        db.add(other_user)
        db.flush()
        db.add(ProjectMembership(
            organization_id=outcome.organization_id, project_id=UUID(other_project["id"]),
            user_id=other_user.id, role="engineer",
        ))
        db.commit()
        monkeypatch.setattr(experience_memory, "get_settings", lambda: SimpleNamespace(hindsight_api_key=object()))
        monkeypatch.setattr(experience_memory, "recall_experiences", lambda *_args, **_kwargs: [])
        recalled = api_module.recall_memory(
            MemoryRecallRequest(project_id=UUID(other_project["id"]), query="pool exhaustion"),
            other_user, db,
        )
        assert any(item["id"] == str(outcome_id) and item["sharing_scope"] == "organization"
                   for item in recalled["memories"])
        with pytest.raises(HTTPException) as denied:
            api_module.submit_memory_correction(
                outcome_id,
                MemoryCorrectionProposalCreate(base_version=2, lessons="Cross project edit",
                                               change_reason="Must be denied."),
                other_user, db,
            )
        assert denied.value.status_code == 404


def test_rejected_and_stale_memory_corrections_do_not_overwrite_current_version(postgres_api, monkeypatch):
    client, sessions = postgres_api
    outcome_id, headers = _create_outcome(client, monkeypatch)
    first = client.post(f"/api/v1/outcomes/{outcome_id}/correction-proposals", headers=headers,
        json={"base_version": 1, "lessons": "Rejected proposed lesson", "change_reason": "Initial proposal."})
    second = client.post(f"/api/v1/outcomes/{outcome_id}/correction-proposals", headers=headers,
        json={"base_version": 1, "remediation": "Apply a bounded pool configuration",
              "change_reason": "Alternative proposal."})
    stale_candidate = client.post(f"/api/v1/outcomes/{outcome_id}/correction-proposals", headers=headers,
        json={"base_version": 1, "outcome": "Requests recovered after a retry",
              "change_reason": "A separate review proposal."})
    assert first.status_code == second.status_code == stale_candidate.status_code == 201
    with sessions() as db:
        before_job = db.scalar(select(MemoryRetentionJob).where(
            MemoryRetentionJob.outcome_id == outcome_id, MemoryRetentionJob.memory_version == 1,
        ))
        before_status = before_job.status
    rejected = client.post(f"/api/v1/memory-correction-proposals/{first.json()['id']}/reject",
                           headers=headers, json={"reason": "The proposed lesson is not supported."})
    assert rejected.status_code == 200 and rejected.json()["status"] == "rejected"
    assert client.get(f"/api/v1/outcomes/{outcome_id}", headers=headers).json()["current_approved_memory_version"] == 1
    with sessions() as db:
        assert db.scalar(select(MemoryRetentionJob.status).where(
            MemoryRetentionJob.outcome_id == outcome_id, MemoryRetentionJob.memory_version == 1,
        )) == before_status
    assert client.post(f"/api/v1/memory-correction-proposals/{second.json()['id']}/approve", headers=headers,
                       json={"reason": "Approved after review."}).status_code == 200
    stale = client.post(f"/api/v1/memory-correction-proposals/{stale_candidate.json()['id']}/approve", headers=headers,
                        json={"reason": "This base version is old."})
    assert stale.status_code == 409
    with sessions() as db:
        proposal = db.get(MemoryCorrectionProposal, UUID(second.json()["id"]))
        stale_proposal = db.get(MemoryCorrectionProposal, UUID(stale_candidate.json()["id"]))
        outcome = db.get(IncidentOutcome, outcome_id)
        assert proposal.status == "approved" and outcome.current_approved_memory_version == 2
        assert stale_proposal.status == "stale"


def test_local_recall_selects_only_current_approved_memory_version(postgres_api, monkeypatch):
    client, sessions = postgres_api
    outcome_id, _headers = _create_outcome(client, monkeypatch)
    with sessions() as db:
        outcome = db.get(IncidentOutcome, outcome_id)
        version_one = db.scalar(select(IncidentOutcomeVersion).where(
            IncidentOutcomeVersion.outcome_id == outcome_id,
            IncidentOutcomeVersion.version == 1,
        ))
        outcome.current_approved_memory_version = None
        version_one.review_status = "superseded"
        db.add(IncidentOutcomeVersion(
            outcome_id=outcome_id, version=2,
            organization_id=outcome.organization_id, project_id=outcome.project_id,
            snapshot={"root_cause": "newcurrentmarker", "remediation": "verified action",
                      "outcome": "recovered", "lessons": "current version lesson",
                      "architecture_context": {"status": "unknown"}},
            review_status="approved", change_reason="test current approved version",
            actor_user_id=outcome.confirmed_by,
        ))
        db.flush()
        outcome.current_approved_memory_version = 2
        db.add(MemoryRetentionJob(
            outcome_id=outcome_id, memory_version=2,
            organization_id=outcome.organization_id, project_id=outcome.project_id,
            status="queued", attempt_count=0, available_at=datetime.now(timezone.utc),
        ))
        db.commit()
        memories = experience_memory.recall_local_experiences(
            db, outcome.organization_id, outcome.project_id, "newcurrentmarker",
        )
    assert len(memories) == 1
    assert memories[0]["id"] == str(outcome_id)
    assert memories[0]["memory_version"] == 2
    assert "newcurrentmarker" in memories[0]["text"]


def test_hindsight_candidates_are_hydrated_from_postgres_and_version_checked(postgres_api, monkeypatch):
    client, sessions = postgres_api
    outcome_id, _headers = _create_outcome(client, monkeypatch)
    with sessions() as db:
        outcome = db.get(IncidentOutcome, outcome_id)
        version = db.scalar(select(IncidentOutcomeVersion).where(
            IncidentOutcomeVersion.outcome_id == outcome_id,
            IncidentOutcomeVersion.version == 1,
        ))
        metadata = {
            "organization_id": str(outcome.organization_id), "project_id": str(outcome.project_id),
            "incident_id": str(outcome.incident_id), "component_id": str(outcome.component_id),
            "source_document_id": str(outcome.id), "sharing_scope": outcome.memory_scope,
            "memory_version": version.version,
            "source_investigation_run_id": None,
            "confirmed_at": outcome.confirmed_at.isoformat(),
            "trust_classification": "confirmed_production_incident_outcome",
        }
        candidate = {"provider_document_id": str(outcome.id), "metadata": metadata,
                     "tags": [f"project:{outcome.project_id}"], "text": "provider stale content"}
        monkeypatch.setattr(experience_memory, "_hindsight_candidates", lambda *_args, **_kwargs: [candidate])
        memories = experience_memory.recall_experiences(
            db, outcome.organization_id, outcome.project_id, "Pool exhaustion",
        )
        assert len(memories) == 1
        assert memories[0]["retrieval_source"] == "hindsight"
        assert "Pool exhaustion caused request failures" in memories[0]["text"]
        assert "provider stale content" not in memories[0]["text"]
        candidate["metadata"] = {**metadata, "memory_version": 0}
        assert experience_memory.recall_experiences(
            db, outcome.organization_id, outcome.project_id, "Pool exhaustion",
        ) == []


def test_memory_job_claim_recovery_and_lease_token_fencing(postgres_api, monkeypatch):
    client, sessions = postgres_api
    outcome_id, _headers = _create_outcome(client, monkeypatch)
    with sessions() as db:
        first = worker._claim_one_memory_job(db, owner="worker-a")
    assert first is not None
    job_id, first_token = first
    with sessions() as db:
        leased = db.get(MemoryRetentionJob, job_id)
        assert leased.status == "leased" and leased.lease_owner == "worker-a"
        leased.lease_expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        db.commit()
    with sessions() as db:
        recovered = worker._claim_one_memory_job(db, owner="worker-b")
    assert recovered is not None and recovered[0] == job_id
    second_token = recovered[1]
    assert second_token != first_token
    assert not worker._complete_memory_job(
        job_id, first_token, status="succeeded", document_id=str(outcome_id), session_factory=sessions,
    )
    assert worker._complete_memory_job(
        job_id, second_token, status="succeeded", document_id=str(outcome_id), session_factory=sessions,
    )
    with sessions() as db:
        job = db.get(MemoryRetentionJob, job_id)
        assert job.status == "succeeded"
        assert job.provider_document_id == str(outcome_id)
        assert job.completed_at is not None
        assert job.lease_token is None


def test_worker_uses_outcome_uuid_and_marks_provider_success(postgres_api, monkeypatch):
    client, sessions = postgres_api
    outcome_id, _headers = _create_outcome(client, monkeypatch)
    with sessions() as db:
        claimed = worker._claim_one_memory_job(db)
    assert claimed is not None
    calls = []
    monkeypatch.setattr(backend.config, "get_settings", lambda: SimpleNamespace(hindsight_api_key=object()))
    worker.process_memory_job(
        *claimed, session_factory=sessions,
        retain=lambda org, content, document_id=None, **kwargs: (
            calls.append((org, content, document_id, kwargs)) or "hindsight-doc-1"
        ),
    )
    assert len(calls) == 1
    assert calls[0][2] == str(outcome_id)
    assert calls[0][3]["memory_version"] == 1
    assert calls[0][3]["component_id"] is not None
    assert calls[0][3]["source_investigation_run_id"] is None
    assert "Pool exhaustion caused request failures" in calls[0][1]
    with sessions() as db:
        job = db.get(MemoryRetentionJob, claimed[0])
        assert job.status == "succeeded" and job.provider_document_id == "hindsight-doc-1"


def test_worker_records_sanitized_backoff_and_provider_unavailable(postgres_api, monkeypatch):
    client, sessions = postgres_api
    _outcome_id, _headers = _create_outcome(client, monkeypatch)
    with sessions() as db:
        claimed = worker._claim_one_memory_job(db)
    assert claimed is not None
    now = datetime(2026, 12, 20, tzinfo=timezone.utc)
    monkeypatch.setattr(backend.config, "get_settings", lambda: SimpleNamespace(hindsight_api_key=object()))
    worker.process_memory_job(
        *claimed, session_factory=sessions,
        retain=lambda *_args, **_kwargs: (_ for _ in ()).throw(httpx.ConnectError("private provider payload")),
        now_fn=lambda: now, jitter_fn=lambda _low, _high: 0,
    )
    with sessions() as db:
        job = db.get(MemoryRetentionJob, claimed[0])
        assert job.status == "retry_wait"
        assert job.last_error_code == "provider_error"
        assert job.available_at == now + timedelta(seconds=6)
        assert "private provider payload" not in str(job.last_error_code)
        job.status = "queued"
        job.available_at = now
        db.commit()
        claimed_again = worker._claim_one_memory_job(db)
    assert claimed_again is not None
    monkeypatch.setattr(backend.config, "get_settings", lambda: SimpleNamespace(hindsight_api_key=None))
    worker.process_memory_job(*claimed_again, session_factory=sessions)
    with sessions() as db:
        job = db.get(MemoryRetentionJob, claimed_again[0])
        assert job.status == "blocked"
        assert job.last_error_code == "hindsight_not_configured"
        assert job.provider_document_id is None
