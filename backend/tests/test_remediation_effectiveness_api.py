from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID, uuid4

from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import UniqueConstraint

from backend.models import Base, ProjectMembership, User
from backend.security import hash_password


def test_effectiveness_migration_is_additive_and_linear():
    root = Path(__file__).resolve().parents[2]
    script = ScriptDirectory.from_config(Config(str(root / "alembic.ini")))
    revision = script.get_revision("cmem_20261221_01")
    assert revision.down_revision == "cmem_20261220_03"
    assert script.get_heads() == ["cmem_20261221_01"]


def test_every_composite_foreign_key_targets_a_matching_unique_key():
    missing = []
    for table in Base.metadata.tables.values():
        for foreign_key in table.foreign_key_constraints:
            elements = list(foreign_key.elements)
            if len(elements) < 2:
                continue
            target = elements[0].column.table
            references = tuple(element.column.name for element in elements)
            unique_tuples = {tuple(column.name for column in target.primary_key.columns)}
            unique_tuples.update(
                tuple(column.name for column in constraint.columns)
                for constraint in target.constraints if isinstance(constraint, UniqueConstraint)
            )
            unique_tuples.update(
                tuple(column.name for column in index.columns)
                for index in target.indexes if index.unique
            )
            if references not in unique_tuples:
                missing.append((foreign_key.name, table.name, target.name, references))
    assert not missing


def test_attempt_scope_identity_key_is_created_before_report_foreign_key():
    root = Path(__file__).resolve().parents[2]
    source = (root / "migrations/versions/cmem_20261221_01_remediation_effectiveness.py").read_text()
    assert 'UniqueConstraint("id", "organization_id", "project_id",\n                            name="uq_remediation_attempt_scope_identity")' in source
    assert 'name="uq_execution_report_scope"' in source
    assert 'name="uq_incident_relationship_scope"' in source
    assert 'name="fk_execution_report_attempt_scope"' in source
    assert 'name="fk_effectiveness_attempt_scope"' in source
    assert source.index('op.create_table(\n        "remediation_attempts"') < source.index(
        'op.create_table(\n        "remediation_execution_reports"'
    )
    assert source.index('op.create_table(\n        "remediation_execution_reports"') < source.index(
        'op.create_table(\n        "remediation_execution_decisions"'
    )
    assert source.index('op.create_table(\n        "incident_relationships"') < source.index(
        'op.create_table(\n        "incident_relationship_decisions"'
    )


def test_attempt_requires_scoped_records_and_separate_project_admin_review(postgres_api):
    client, sessions = postgres_api
    slug = f"effect-{uuid4().hex[:10]}"
    email = f"owner-{uuid4().hex[:8]}@example.com"
    client.post("/api/v1/auth/register", json={
        "organization_name": "Effectiveness test", "organization_slug": slug,
        "email": email, "password": "a-long-test-password-123",
    })
    token = client.post("/api/v1/auth/login", json={
        "organization_slug": slug, "email": email, "password": "a-long-test-password-123",
    }).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    project = client.post("/api/v1/projects", headers=headers, json={"name": "Orders", "slug": "orders"}).json()
    component = client.post("/api/v1/components", headers=headers, json={
        "project_id": project["id"], "external_id": "orders-api", "name": "Orders API",
        "kind": "api", "environment": "test", "region": "west",
    }).json()
    incident = client.post("/api/v1/incidents", headers=headers, json={
        "project_id": project["id"], "title": "Pool saturation",
    }).json()
    remediation = client.post("/api/v1/remediations", headers=headers, json={
        "project_id": project["id"], "title": "Restore pool size", "strategy": "Set a reviewed pool cap.",
    }).json()
    now = datetime.now(timezone.utc)
    plan = {
        "baseline_start": (now - timedelta(hours=3)).isoformat(),
        "baseline_end": (now - timedelta(hours=2)).isoformat(),
        "observation_window_seconds": 3600,
        "metric_targets": [{"metric_name": "errors", "operator": "lte", "threshold": 1,
                            "aggregation": "mean", "minimum_samples": 2, "max_gap_seconds": 300}],
    }
    created = client.post(f"/api/v1/remediations/{remediation['id']}/attempts", headers=headers, json={
        "incident_id": incident["id"], "component_id": component["id"],
        "environment": "test", "region": "west", "plan": plan,
    })
    assert created.status_code == 201, created.text
    attempt = created.json()
    assert attempt["status"] == "not_reported"
    assert attempt["plan_snapshot"]["trust_requirements"]["evidence_classification"] == "trusted_production_provider_only"
    other_project = client.post("/api/v1/projects", headers=headers, json={
        "name": "Payments", "slug": "payments",
    }).json()
    other_incident = client.post("/api/v1/incidents", headers=headers, json={
        "project_id": other_project["id"], "title": "Other project incident",
    }).json()
    cross_project = client.post(f"/api/v1/remediations/{remediation['id']}/attempts", headers=headers, json={
        "incident_id": other_incident["id"], "component_id": component["id"],
        "environment": "test", "region": "west", "plan": plan,
    })
    assert cross_project.status_code == 404

    report = client.post(f"/api/v1/remediation-attempts/{attempt['id']}/execution-reports", headers=headers, json={
        "executor_label": "platform team", "executed_at": datetime.now(timezone.utc).isoformat(),
        "execution_result": "failed", "details": "Deployment rolled back during health checks.",
    })
    assert report.status_code == 201, report.text
    assert report.json()["confirmation_status"] == "unreviewed"
    assert client.post(f"/api/v1/remediation-attempts/{attempt['id']}/confirmations", headers=headers,
                       json={"decision": "confirmed", "reason": "Reviewed."}).status_code == 403

    profile = client.get("/api/v1/auth/me", headers=headers).json()
    with sessions() as db:
        reviewer = User(
            organization_id=UUID(profile["organization_id"]),
            email=f"reviewer-{uuid4().hex[:8]}@example.com",
            password_hash=hash_password("another-long-test-password-123"), role="member",
        )
        db.add(reviewer)
        db.flush()
        db.add(ProjectMembership(
            organization_id=UUID(profile["organization_id"]), project_id=UUID(project["id"]),
            user_id=reviewer.id, role="project_admin",
        ))
        db.commit()
        reviewer_email = reviewer.email
    reviewer_token = client.post("/api/v1/auth/login", json={
        "organization_slug": slug, "email": reviewer_email,
        "password": "another-long-test-password-123",
    }).json()["access_token"]
    reviewer_headers = {"Authorization": f"Bearer {reviewer_token}"}
    confirmation = client.post(f"/api/v1/remediation-attempts/{attempt['id']}/confirmations",
        headers=reviewer_headers, json={"decision": "confirmed", "reason": "Independent review confirmed rollback."})
    assert confirmation.status_code == 200, confirmation.text
    assert confirmation.json()["confirmation_status"] == "confirmed"
    review = client.post(f"/api/v1/remediation-attempts/{attempt['id']}/effectiveness-reviews",
                         headers=reviewer_headers)
    assert review.status_code == 201, review.text
    assert review.json()["status"] == "failed"
    listed = client.get(f"/api/v1/incidents/{incident['id']}/remediation-attempts", headers=headers)
    assert listed.status_code == 200
    assert listed.json()[0]["status"] == "execution_failed"
