from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest
from sqlalchemy import select

import backend.config
from backend import api as api_module
from backend import worker as worker_module
from backend.models import (
    Incident,
    IncidentOutcome,
    IncidentOutcomeVersion,
    InvestigationRun,
    MemoryRetentionJob,
)
from backend.services import experience_memory
from backend.services.evidence import record_provider_evidence, record_untrusted_evidence


def test_authenticated_tenant_scoped_project_incident_evidence_workflow(postgres_api) -> None:
    client, _ = postgres_api
    slug = f"test-{uuid4().hex[:12]}"
    email = f"operator-{uuid4().hex[:8]}@example.com"
    registered = client.post("/api/v1/auth/register", json={
        "organization_name": "Test Workspace", "organization_slug": slug,
        "email": email, "password": "a-long-test-password-123",
    })
    assert registered.status_code == 201, registered.text
    organization = registered.json()

    login = client.post("/api/v1/auth/login", json={
        "organization_slug": slug, "email": email, "password": "a-long-test-password-123",
    })
    assert login.status_code == 200
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    assert client.get("/api/v1/organizations/me", headers=headers).json()["id"] == organization["id"]
    assert client.get("/api/v1/auth/me", headers=headers).json()["role"] == "admin"

    project = client.post("/api/v1/projects", headers=headers,
                          json={"name": "Orders", "slug": "orders"})
    assert project.status_code == 201, project.text
    project_id = project.json()["id"]

    incident = client.post("/api/v1/incidents", headers=headers, json={
        "project_id": project_id, "title": "Connection exhaustion",
        "description": "Synthetic API workflow test",
    })
    assert incident.status_code == 201, incident.text

    component = client.post("/api/v1/components", headers=headers, json={
        "project_id": project_id, "external_id": "svc:orders-api", "name": "orders-api",
        "kind": "service", "environment": "test", "attributes": {"database": "postgres"},
    })
    assert component.status_code == 201, component.text

    evidence = client.post("/api/v1/evidence", headers=headers, json={
        "incident_id": incident.json()["id"], "component_id": component.json()["id"],
        "provider": "fixture", "source_ref": "fixture://test/connection-mode",
        "evidence_type": "configuration", "payload": {"connection_mode": "direct_postgres"},
        "observed_at": "2026-12-16T10:00:00Z", "authority": "synthetic",
        "environment": "test",
    })
    assert evidence.status_code == 201, evidence.text
    assert evidence.json()["authority"] == "synthetic"
    assert evidence.json()["incident_id"] == incident.json()["id"]
    assert client.get("/api/v1/evidence", headers=headers).json()[0]["id"] == evidence.json()["id"]

    other_project = client.post("/api/v1/projects", headers=headers,
                                json={"name": "Payments", "slug": "payments"}).json()
    other_component = client.post("/api/v1/components", headers=headers, json={
        "project_id": other_project["id"], "external_id": "svc:payments-api", "name": "payments-api",
        "kind": "service", "environment": "test",
    }).json()
    mismatched_scope = client.post("/api/v1/evidence", headers=headers, json={
        "incident_id": incident.json()["id"], "component_id": other_component["id"],
        "provider": "fixture", "source_ref": "fixture://cross-project", "evidence_type": "claim",
        "payload": {}, "observed_at": "2026-12-16T10:00:00Z", "authority": "unverified",
    })
    assert mismatched_scope.status_code == 422

    forged = client.post("/api/v1/evidence", headers=headers, json={
        "provider": "user", "source_ref": "user://claimed", "evidence_type": "claim",
        "payload": {}, "observed_at": "2026-12-16T10:00:00Z", "authority": "authoritative",
    })
    assert forged.status_code == 422

    other_slug = f"test-{uuid4().hex[:12]}"
    other_email = f"operator-{uuid4().hex[:8]}@example.com"
    other_org = client.post("/api/v1/auth/register", json={
        "organization_name": "Other Workspace", "organization_slug": other_slug,
        "email": other_email, "password": "a-long-test-password-123",
    })
    assert other_org.status_code == 201
    other_token = client.post("/api/v1/auth/login", json={
        "organization_slug": other_slug, "email": other_email,
        "password": "a-long-test-password-123",
    }).json()["access_token"]
    other_headers = {"Authorization": f"Bearer {other_token}"}
    assert client.get("/api/v1/projects", headers=other_headers).json() == []
    foreign_incident = client.post("/api/v1/incidents", headers=other_headers, json={
        "project_id": project_id, "title": "cross-tenant attempt",
    })
    assert foreign_incident.status_code == 404
    telemetry = client.get(f"/api/v1/telemetry/components/{component.json()['id']}", headers=headers)
    assert telemetry.status_code == 200, telemetry.text
    assert telemetry.json()["data_classification"] == "synthetic_fixture"
    assert {telemetry.json()["sources"][name]["status"] for name in
            ("prometheus", "tempo", "loki")} == {"synthetic"}
    assert telemetry.json()["sources"]["otlp"]["status"] == "empty"
    assert client.get(f"/api/v1/telemetry/components/{component.json()['id']}",
                      headers=other_headers).status_code == 404


def test_confirmed_resolution_is_durable_and_memory_retention_is_tenant_scoped(postgres_api, monkeypatch) -> None:
    client, sessions = postgres_api
    slug = f"outcome-{uuid4().hex[:10]}"
    email = f"sre-{uuid4().hex[:8]}@example.com"
    client.post("/api/v1/auth/register", json={"organization_name": "Outcome workspace",
        "organization_slug": slug, "email": email, "password": "a-long-test-password-123"})
    token = client.post("/api/v1/auth/login", json={"organization_slug": slug,
        "email": email, "password": "a-long-test-password-123"}).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    project = client.post("/api/v1/projects", headers=headers,
                          json={"name": "Orders", "slug": "orders"}).json()
    component = client.post("/api/v1/components", headers=headers, json={
        "project_id": project["id"], "external_id": "orders-api", "name": "orders-api",
        "kind": "service", "environment": "production"}).json()
    incident = client.post("/api/v1/incidents", headers=headers, json={
        "project_id": project["id"], "title": "Connection exhaustion"}).json()
    observed_at = datetime.now(timezone.utc) - timedelta(minutes=1)
    auth_user = client.get("/api/v1/auth/me", headers=headers).json()
    organization_id = UUID(auth_user["organization_id"])
    with sessions() as db:
        source_incident = db.get(Incident, UUID(incident["id"]))
        source_run = InvestigationRun(
            organization_id=organization_id, project_id=UUID(project["id"]),
            incident_id=source_incident.id, component_id=UUID(component["id"]),
            actor_user_id=UUID(auth_user["id"]), status="completed", report={
                "summary": "Original persisted investigation",
                "architecture_context": {
                    "status": "historical", "mode": "historical_incident",
                    "valid_time": source_incident.occurred_at.isoformat(),
                    "known_at": datetime.now(timezone.utc).isoformat(), "reason": None,
                    "scope": {"organization_id": str(organization_id),
                              "project_id": project["id"], "incident_id": incident["id"],
                              "component_id": component["id"], "environment": "production",
                              "region": None},
                    "snapshot": {"attributes": {"database.pool": 20},
                                 "dependencies": ["postgres"], "conflicts": {},
                                 "event_ids": [str(uuid4())]},
                },
            },
        )
        db.add(source_run)
        db.commit()
        source_run_id = source_run.id
    with sessions() as db:
        record_provider_evidence(
            db, organization_id=organization_id,
            component_id=UUID(component["id"]), provider="verified-test-provider",
            source_ref="test://trusted-memory-evidence", evidence_type="telemetry.metrics",
            payload={"private_marker": "trusted-memory-evidence-payload-marker"},
            observed_at=observed_at, environment="production", region=None,
            source_metadata={"provider_connected": True, "classification": "verified-test"},
            incident_id=UUID(incident["id"]),
        )
        record_untrusted_evidence(
            db, organization_id=organization_id,
            component_id=UUID(component["id"]), provider="synthetic-test-provider",
            source_ref="test://synthetic-memory-evidence", evidence_type="telemetry.metrics",
            payload={"private_marker": "synthetic-memory-evidence-payload-marker"},
            observed_at=observed_at, authority="synthetic", environment="production",
            source_metadata={"classification": "synthetic_demo_fixture", "provider_connected": False},
            incident_id=UUID(incident["id"]),
        )
        db.commit()
    monkeypatch.setattr(backend.config, "get_settings", lambda: SimpleNamespace(hindsight_api_key=object()))
    monkeypatch.setattr(api_module, "state_at", lambda *_args, **_kwargs: (_ for _ in ()).throw(
        AssertionError("outcome resolution must not reconstruct architecture")))
    response = client.post(f"/api/v1/incidents/{incident['id']}/resolve", headers=headers, json={
        "component_id": component["id"], "root_cause": "Pool exhaustion from excess direct connections",
        "remediation": "Set bounded connection pool and restart workers",
        "outcome": "Connection count returned below limit", "lessons": "Check architecture assumptions after migrations",
        "source_investigation_run_id": str(source_run_id)})
    assert response.status_code == 201, response.text
    assert response.json()["retention_status"] == "queued"
    assert response.json()["memory_status"] == "queued"
    assert response.json()["memory_id"] is None
    linked_run = client.get(f"/api/v1/investigations/{source_run_id}", headers=headers).json()
    confirmation = linked_run["report"]["outcome_confirmation"]
    assert confirmation["outcome_id"] == response.json()["id"]
    assert confirmation["source_investigation_run_id"] == str(source_run_id)
    assert confirmation["architecture_context"]["status"] == "historical"
    assert confirmation["architecture_context"]["valid_time"] == linked_run["report"]["architecture_context"]["valid_time"]
    assert confirmation["architecture_context"]["known_at"] == linked_run["report"]["architecture_context"]["known_at"]
    assert confirmation["architecture_context"]["snapshot"] == linked_run["report"]["architecture_context"]["snapshot"]
    with sessions() as db:
        version = db.scalar(select(IncidentOutcomeVersion).where(
            IncidentOutcomeVersion.outcome_id == UUID(response.json()["id"]),
        ))
        job = db.scalar(select(MemoryRetentionJob).where(
            MemoryRetentionJob.outcome_id == UUID(response.json()["id"]),
        ))
        assert version is not None and version.review_status == "approved"
        assert version.source_investigation_run_id == source_run_id
        assert version.snapshot["architecture_context"] == confirmation["architecture_context"]
        assert job is not None and job.memory_version == 1 and job.status == "queued"
        serialized = str(version.snapshot)
        assert "trusted-memory-evidence-payload-marker" not in serialized
        assert "synthetic-memory-evidence-payload-marker" not in serialized
        outcome = db.get(IncidentOutcome, UUID(response.json()["id"]))
        outcome.memory_status = "retained"
        outcome.memory_id = "legacy-document-must-not-win"
        job.status = "blocked"
        job.last_error_code = "hindsight_not_configured"
        job_id = job.id
        db.commit()
    listed = client.get("/api/v1/outcomes", headers=headers).json()[0]
    assert listed["retention_status"] == "blocked"
    assert listed["memory_status"] == "not_configured"
    assert listed["memory_id"] is None
    retry = client.post(f"/api/v1/outcomes/{response.json()['id']}/retain", headers=headers)
    assert retry.status_code == 200, retry.text
    assert retry.json()["retention_status"] == "queued"
    retry_again = client.post(f"/api/v1/outcomes/{response.json()['id']}/retain", headers=headers)
    assert retry_again.status_code == 200 and retry_again.json()["retention_status"] == "queued"
    detail = client.get(f"/api/v1/outcomes/{response.json()['id']}", headers=headers)
    assert detail.status_code == 200 and detail.json()["retention_status"] == "queued"
    with sessions() as db:
        jobs = list(db.scalars(select(MemoryRetentionJob).where(
            MemoryRetentionJob.outcome_id == UUID(response.json()["id"]),
        )))
        assert len(jobs) == 1 and jobs[0].id == job_id
        assert jobs[0].status == "queued"
    assert client.get("/api/v1/incidents", headers=headers).json()[0]["status"] == "resolved"
    assert client.get("/api/v1/outcomes", headers=headers).json()[0]["id"] == response.json()["id"]
    assert client.post(f"/api/v1/incidents/{incident['id']}/resolve", headers=headers, json={
        "component_id": component["id"], "root_cause": "duplicate attempt", "remediation": "no-op",
        "outcome": "no-op"}).status_code == 409
    other_slug = f"other-{uuid4().hex[:10]}"
    client.post("/api/v1/auth/register", json={"organization_name": "Other",
        "organization_slug": other_slug, "email": "other@example.com", "password": "a-long-test-password-456"})
    other_token = client.post("/api/v1/auth/login", json={"organization_slug": other_slug,
        "email": "other@example.com", "password": "a-long-test-password-456"}).json()["access_token"]
    assert client.get("/api/v1/outcomes", headers={"Authorization": f"Bearer {other_token}"}).json() == []


def test_outcome_version_and_job_creation_roll_back_with_resolution(postgres_api, monkeypatch):
    client, sessions = postgres_api
    slug = f"rollback-{uuid4().hex[:8]}"
    email = f"rollback-{uuid4().hex[:8]}@example.com"
    assert client.post("/api/v1/auth/register", json={
        "organization_name": "Rollback", "organization_slug": slug,
        "email": email, "password": "a-long-test-password-123",
    }).status_code == 201
    token = client.post("/api/v1/auth/login", json={
        "organization_slug": slug, "email": email,
        "password": "a-long-test-password-123",
    }).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    project = client.post("/api/v1/projects", headers=headers,
                          json={"name": "Rollback", "slug": "rollback"}).json()
    component = client.post("/api/v1/components", headers=headers, json={
        "project_id": project["id"], "external_id": "rollback-service", "name": "rollback-service",
        "kind": "service", "environment": "production",
    }).json()
    incident = client.post("/api/v1/incidents", headers=headers, json={
        "project_id": project["id"], "title": "Rollback outcome transaction",
    }).json()
    user = client.get("/api/v1/auth/me", headers=headers).json()
    with sessions() as db:
        run = InvestigationRun(
            organization_id=UUID(user["organization_id"]), project_id=UUID(project["id"]),
            incident_id=UUID(incident["id"]), component_id=UUID(component["id"]),
            actor_user_id=UUID(user["id"]), status="completed", report={"original": True},
        )
        db.add(run)
        db.commit()
        run_id = run.id
    monkeypatch.setattr(api_module, "_memory_snapshot",
                        lambda *_args, **_kwargs: (_ for _ in ()).throw(RuntimeError("forced test failure")))
    with pytest.raises(RuntimeError, match="forced test failure"):
        client.post(f"/api/v1/incidents/{incident['id']}/resolve", headers=headers, json={
            "component_id": component["id"], "root_cause": "Pool exhaustion caused request failures",
            "remediation": "Set a bounded connection pool", "outcome": "Requests recovered",
            "source_investigation_run_id": str(run_id),
        })
    with sessions() as db:
        assert db.get(Incident, UUID(incident["id"])).status == "open"
        assert db.scalar(select(IncidentOutcome).where(IncidentOutcome.incident_id == UUID(incident["id"]))) is None
        persisted_run = db.get(InvestigationRun, run_id)
        assert persisted_run.report == {"original": True}
        assert db.scalar(select(IncidentOutcomeVersion.id).where(
            IncidentOutcomeVersion.project_id == UUID(project["id"]),
        )) is None
        assert db.scalar(select(MemoryRetentionJob.id).where(
            MemoryRetentionJob.project_id == UUID(project["id"]),
        )) is None


def test_worker_persists_investigation_architecture_snapshot_verbatim(postgres_api, monkeypatch):
    client, sessions = postgres_api
    slug = f"worker-snapshot-{uuid4().hex[:8]}"
    email = f"worker-{uuid4().hex[:8]}@example.com"
    assert client.post("/api/v1/auth/register", json={
        "organization_name": "Worker Snapshot", "organization_slug": slug,
        "email": email, "password": "a-long-test-password-123",
    }).status_code == 201
    token = client.post("/api/v1/auth/login", json={
        "organization_slug": slug, "email": email, "password": "a-long-test-password-123",
    }).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    project = client.post("/api/v1/projects", headers=headers,
                          json={"name": "Snapshot", "slug": "snapshot"}).json()
    component = client.post("/api/v1/components", headers=headers, json={
        "project_id": project["id"], "external_id": "snapshot-service",
        "name": "snapshot-service", "kind": "service", "environment": "production",
    }).json()
    incident = client.post("/api/v1/incidents", headers=headers, json={
        "project_id": project["id"], "title": "Worker snapshot incident",
    }).json()
    job = client.post(f"/api/v1/incidents/{incident['id']}/investigation-jobs", headers=headers,
                      json={"component_id": component["id"], "environment": "production"})
    assert job.status_code == 202, job.text
    occurred_at = datetime.fromisoformat(incident["occurred_at"].replace("Z", "+00:00"))
    known_at = datetime.now(timezone.utc)
    organization_id = client.get("/api/v1/auth/me", headers=headers).json()["organization_id"]
    report = {"summary": "worker fixture", "architecture_context": {
        "status": "historical", "mode": "historical_incident",
        "valid_time": occurred_at.isoformat(), "known_at": known_at.isoformat(),
        "reason": None, "scope": {"organization_id": organization_id,
            "project_id": project["id"], "incident_id": incident["id"],
            "component_id": component["id"], "environment": "production", "region": None},
        "snapshot": {"attributes": {"database.pool": 30},
                     "dependencies": ["postgres"], "conflicts": {},
                     "event_ids": [str(uuid4())]},
    }}
    monkeypatch.setattr(worker_module, "run_investigation", lambda **_kwargs: report)
    job_id = UUID(job.json()["id"])
    with sessions() as db:
        assert worker_module._claim_one(db) == job_id
    worker_module.process_job(job_id, session_factory=sessions)
    saved = client.get(f"/api/v1/incidents/{incident['id']}/investigations", headers=headers).json()[0]
    assert saved["report"] == report
    assert saved["report"]["architecture_context"]["valid_time"] == occurred_at.isoformat()
    assert saved["report"]["architecture_context"]["known_at"] == known_at.isoformat()


def test_project_scoped_memory_recall_and_explicit_organization_sharing(postgres_api, monkeypatch):
    client, _sessions = postgres_api
    slug = f"memory-scope-{uuid4().hex[:8]}"
    email = f"owner-{uuid4().hex[:8]}@example.com"
    client.post("/api/v1/auth/register", json={"organization_name": "Memory scope",
        "organization_slug": slug, "email": email, "password": "a-long-test-password-123"})
    token = client.post("/api/v1/auth/login", json={"organization_slug": slug,
        "email": email, "password": "a-long-test-password-123"}).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    project_a = client.post("/api/v1/projects", headers=headers,
                            json={"name": "Memory A", "slug": "memory-a"}).json()
    project_b = client.post("/api/v1/projects", headers=headers,
                            json={"name": "Memory B", "slug": "memory-b"}).json()
    monkeypatch.setattr(backend.config, "get_settings", lambda: SimpleNamespace(hindsight_api_key=None))
    monkeypatch.setattr(experience_memory, "get_settings",
                        lambda: SimpleNamespace(hindsight_api_key=None))

    def resolve(project, title, share=False):
        incident = client.post("/api/v1/incidents", headers=headers, json={
            "project_id": project["id"], "title": title,
        }).json()
        component = client.post("/api/v1/components", headers=headers, json={
            "project_id": project["id"], "external_id": f"svc:{uuid4().hex[:8]}",
            "name": "memory-service", "kind": "service", "environment": "production",
        }).json()
        response = client.post(f"/api/v1/incidents/{incident['id']}/resolve", headers=headers, json={
            "component_id": component["id"], "root_cause": f"database outage: {title}",
            "remediation": "restart the database connection pool",
            "outcome": "database traffic recovered", "lessons": "verify database health",
            "share_organization_wide": share,
        })
        assert response.status_code == 201, response.text
        return response.json()

    private_a = resolve(project_a, "private A database outage")
    shared_a = resolve(project_a, "shared database outage", share=True)
    private_b = resolve(project_b, "private B database outage")
    assert private_a["memory_scope"] == private_b["memory_scope"] == "project"
    assert shared_a["memory_scope"] == "organization"

    recall_a = client.post("/api/v1/memory/recall", headers=headers,
                           json={"project_id": project_a["id"], "query": "database outage"})
    recall_b = client.post("/api/v1/memory/recall", headers=headers,
                           json={"project_id": project_b["id"], "query": "database outage"})
    ids_a = {item["id"] for item in recall_a.json()["memories"]}
    ids_b = {item["id"] for item in recall_b.json()["memories"]}
    assert recall_a.json()["status"] == "postgresql_only"
    assert all(item["retrieval_source"] == "postgresql" for item in recall_a.json()["memories"])
    assert all(item["advisory_only"] is True for item in recall_b.json()["memories"])
    assert ids_a == {private_a["id"], shared_a["id"]}
    assert ids_b == {private_b["id"], shared_a["id"]}


def test_simulation_outcome_is_ineligible_for_retention_job(monkeypatch):
    incident = SimpleNamespace(
        id=uuid4(), organization_id=uuid4(), project_id=uuid4(), status="resolved", title="Synthetic",
    )
    component = SimpleNamespace(
        id=uuid4(), organization_id=incident.organization_id, project_id=incident.project_id,
        external_id="synthetic-service",
    )
    record = SimpleNamespace(
        incident_id=incident.id, component_id=component.id,
        organization_id=incident.organization_id, project_id=incident.project_id,
        confirmed_by=uuid4(), memory_scope="project", confirmed_at=datetime.now(timezone.utc),
        memory_status="pending", memory_error=None, memory_attempted_at=None,
    )
    db = SimpleNamespace(get=lambda model, _id: incident if model.__name__ == "Incident" else component,
                         commit=lambda: None)
    monkeypatch.setattr(api_module, "is_simulation_project", lambda *_args: True)
    status, error_code = api_module._initial_retention_job_status(db, record, incident, component)
    assert status == "skipped"
    assert error_code == "outcome_ineligible"


def test_alert_correlation_followups_project_invites_and_investigation_queue(postgres_api) -> None:
    client, _ = postgres_api
    slug = f"ops-{uuid4().hex[:10]}"
    email = f"admin-{uuid4().hex[:8]}@example.com"
    assert client.post("/api/v1/auth/register", json={
        "organization_name": "Ops", "organization_slug": slug,
        "email": email, "password": "a-long-test-password-123",
    }).status_code == 201
    token = client.post("/api/v1/auth/login", json={
        "organization_slug": slug, "email": email, "password": "a-long-test-password-123",
    }).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    project = client.post("/api/v1/projects", headers=headers,
                          json={"name": "Orders", "slug": "orders"}).json()
    component = client.post("/api/v1/components", headers=headers, json={
        "project_id": project["id"], "external_id": "orders-api", "name": "orders-api",
        "kind": "service", "environment": "test",
    }).json()
    assert client.get("/api/v1/projects", headers=headers).json()[0]["id"] == project["id"]

    invitation_path = f"/api/v1/projects/{project['id']}/invitations"
    assert client.post(invitation_path, headers={"Authorization": "Bearer invalid"}, json={}).status_code == 401
    invitation = client.post(invitation_path, headers=headers, json={
        "project_id": project["id"], "email": "engineer@example.com", "role": "engineer",
    })
    assert invitation.status_code == 201, invitation.text
    assert client.post("/api/v1/invitations/accept", json={
        "invitation_token": invitation.json()["invitation_token"],
        "password": "another-long-test-password-456",
    }).status_code == 204
    engineer_token = client.post("/api/v1/auth/login", json={
        "organization_slug": slug, "email": "engineer@example.com",
        "password": "another-long-test-password-456",
    }).json()["access_token"]
    engineer_headers = {"Authorization": f"Bearer {engineer_token}"}
    assert client.get("/api/v1/projects", headers=engineer_headers).json()[0]["id"] == project["id"]

    key = client.post("/api/v1/alert-ingest-keys", headers=headers,
                      json={"project_id": project["id"], "name": "test-provider"})
    assert key.status_code == 201, key.text
    ingest_headers = {"Authorization": f"Bearer {key.json()['ingest_key']}"}
    alert = {"external_id": "alert-1", "component_id": component["id"],
             "fingerprint": "connection-exhaustion", "title": "Connection pool high",
             "severity": "critical", "payload": {"fixture": True}}
    first = client.post("/api/v1/alerts/ingest", headers=ingest_headers, json=alert)
    assert first.status_code == 202, first.text
    correlated = client.post("/api/v1/alerts/ingest", headers=ingest_headers, json={
        **alert, "external_id": "alert-2", "title": "Connection pool still high",
    })
    assert correlated.status_code == 202, correlated.text
    assert correlated.json()["incident_id"] == first.json()["incident_id"]
    duplicate = client.post("/api/v1/alerts/ingest", headers=ingest_headers, json=alert)
    assert duplicate.json()["id"] == first.json()["id"]
    assert duplicate.json()["occurrence_count"] == 2
    assert len(client.get(f"/api/v1/alerts?project_id={project['id']}", headers=headers).json()) == 2

    alertmanager_payload = {"status": "firing", "groupLabels": {"alertname": "PoolPressure"},
        "alerts": [{"status": "firing", "fingerprint": "am-pool-pressure",
            "labels": {"service": "orders-api", "severity": "page", "alertname": "PoolPressure"},
            "annotations": {"summary": "Database pool exhausted", "description": "Pool saturation"},
            "startsAt": "2026-12-16T12:00:00Z"}]}
    manager = client.post("/api/v1/alerts/alertmanager", headers=ingest_headers, json=alertmanager_payload)
    assert manager.status_code == 202, manager.text
    assert manager.json() == {"accepted": 1, "resolved": 0, "ignored": 0}
    manager_alert = next(row for row in client.get(
        f"/api/v1/alerts?project_id={project['id']}", headers=headers).json()
        if row["external_id"] == "alertmanager:am-pool-pressure")
    assert manager_alert["severity"] == "critical"
    assert manager_alert["incident_id"]
    resolved = client.post("/api/v1/alerts/alertmanager", headers=ingest_headers, json={
        "status": "resolved", "alerts": [{**alertmanager_payload["alerts"][0], "status": "resolved"}]})
    assert resolved.status_code == 202, resolved.text
    assert resolved.json() == {"accepted": 0, "resolved": 1, "ignored": 0}
    manager_alert_after = next(row for row in client.get(
        f"/api/v1/alerts?project_id={project['id']}", headers=headers).json()
        if row["id"] == manager_alert["id"])
    assert manager_alert_after["status"] == "resolved"
    refired = client.post("/api/v1/alerts/alertmanager", headers=ingest_headers, json={
        "status": "firing", "alerts": [alertmanager_payload["alerts"][0]]})
    assert refired.status_code == 202, refired.text
    reopened = next(row for row in client.get(
        f"/api/v1/alerts?project_id={project['id']}", headers=headers).json()
        if row["id"] == manager_alert["id"])
    assert reopened["status"] == "active"
    assert reopened["incident_id"]

    followup = client.post("/api/v1/follow-ups", headers=engineer_headers, json={
        "incident_id": first.json()["incident_id"], "title": "Review connection limits",
    })
    assert followup.status_code == 201, followup.text
    changed = client.patch(f"/api/v1/follow-ups/{followup.json()['id']}", headers=engineer_headers,
                           json={"status": "in_progress"})
    assert changed.status_code == 200 and changed.json()["status"] == "in_progress"

    job = client.post(f"/api/v1/incidents/{first.json()['incident_id']}/investigation-jobs",
                      headers=engineer_headers, json={"component_id": component["id"],
                      "environment": "test", "query": "connection pool"})
    assert job.status_code == 202, job.text
    assert job.json()["status"] == "queued"
    assert client.get(f"/api/v1/investigation-jobs/{job.json()['id']}",
                      headers=engineer_headers).json()["status"] == "queued"
