from datetime import datetime, timezone
from uuid import UUID, uuid4

import pytest

from backend.models import AssumptionSource, EvidenceRecord, User
from backend.security import hash_password


PASSWORD = "project-access-test-password-42"


def _workspace(client):
    slug = f"scope-{uuid4().hex[:10]}"
    email = f"owner-{uuid4().hex[:8]}@example.com"
    registered = client.post("/api/v1/auth/register", json={
        "organization_name": "Project scope tests", "organization_slug": slug,
        "email": email, "password": PASSWORD,
    })
    assert registered.status_code == 201, registered.text
    token = client.post("/api/v1/auth/login", json={
        "organization_slug": slug, "email": email, "password": PASSWORD,
    }).json()["access_token"]
    return slug, {"Authorization": f"Bearer {token}"}


def _project(client, headers, name):
    response = client.post("/api/v1/projects", headers=headers,
                           json={"name": name, "slug": f"{name.lower()}-{uuid4().hex[:6]}"})
    assert response.status_code == 201, response.text
    return response.json()


def _invite(client, owner_headers, slug, project_id, role):
    email = f"{role}-{uuid4().hex[:8]}@example.com"
    invitation = client.post(f"/api/v1/projects/{project_id}/invitations", headers=owner_headers,
                             json={"project_id": project_id, "email": email, "role": role})
    assert invitation.status_code == 201, invitation.text
    accepted = client.post("/api/v1/invitations/accept", json={
        "invitation_token": invitation.json()["invitation_token"], "password": PASSWORD,
    })
    assert accepted.status_code == 204, accepted.text
    token = client.post("/api/v1/auth/login", json={
        "organization_slug": slug, "email": email, "password": PASSWORD,
    }).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def _setup_project_records(client, headers, project):
    component = client.post("/api/v1/components", headers=headers, json={
        "project_id": project["id"], "external_id": f"svc-{uuid4().hex[:6]}",
        "name": "test-service", "kind": "service", "environment": "test",
    })
    assert component.status_code == 201, component.text
    incident = client.post("/api/v1/incidents", headers=headers, json={
        "project_id": project["id"], "title": "Source incident",
    })
    assert incident.status_code == 201, incident.text
    remediation = client.post("/api/v1/remediations", headers=headers, json={
        "project_id": project["id"], "title": "Test remediation", "strategy": "Test strategy",
    })
    assert remediation.status_code == 201, remediation.text
    return component.json(), incident.json(), remediation.json()


def _assumption_payload(component, incident, *, evidence_ids=None):
    return {
        "component_id": component["id"], "environment": "test", "region": None,
        "precondition_key": "test-source", "origin": "explicit", "predicate_target": "attribute",
        "attribute_path": "test.value", "related_component_id": None,
        "operator": "equals", "expected": "ok", "freshness_ttl_seconds": 3600,
        "required": True, "incident_ids": [incident["id"]], "evidence_ids": evidence_ids or [],
    }


def _create_assumption(client, headers, remediation, component, incident, *, evidence_ids=None):
    response = client.post(
        f"/api/v1/remediations/{remediation['id']}/preconditions", headers=headers,
        json=_assumption_payload(component, incident, evidence_ids=evidence_ids),
    )
    return response


def test_project_assumption_permissions_and_cross_project_reads(postgres_api):
    client, sessions = postgres_api
    slug, owner_headers = _workspace(client)
    project_a, project_b = _project(client, owner_headers, "Alpha"), _project(client, owner_headers, "Beta")
    component_a, incident_a, remediation_a = _setup_project_records(client, owner_headers, project_a)
    component_b, incident_b, remediation_b = _setup_project_records(client, owner_headers, project_b)
    viewer = _invite(client, owner_headers, slug, project_a["id"], "viewer")
    engineer = _invite(client, owner_headers, slug, project_a["id"], "engineer")
    project_admin = _invite(client, owner_headers, slug, project_a["id"], "project_admin")

    own = _create_assumption(client, owner_headers, remediation_a, component_a, incident_a)
    assert own.status_code == 201, own.text
    assumption_id = own.json()["id"]
    other_assumption = _create_assumption(client, owner_headers, remediation_b, component_b, incident_b)
    assert other_assumption.status_code == 201, other_assumption.text
    verification = client.post("/api/v1/verification", headers=owner_headers, json={
        "remediation_id": remediation_a["id"], "component_id": component_a["id"],
        "environment": "test", "region": None,
    })
    assert verification.status_code == 201, verification.text
    other_verification = client.post("/api/v1/verification", headers=owner_headers, json={
        "remediation_id": remediation_b["id"], "component_id": component_b["id"],
        "environment": "test", "region": None,
    })
    assert other_verification.status_code == 201, other_verification.text

    # A same-organization member has no access to another project, including read routes.
    cross_create = _create_assumption(client, viewer, remediation_b, component_b, incident_b)
    assert cross_create.status_code == 404
    assert client.get(f"/api/v1/remediations/{remediation_b['id']}/preconditions?component_id={component_b['id']}",
                      headers=viewer).status_code == 404
    assert client.get(f"/api/v1/assumptions/{other_assumption.json()['id']}/lifecycle",
                      headers=viewer).status_code == 404
    assert client.post(f"/api/v1/assumptions/{other_assumption.json()['id']}/lifecycle",
                       headers=viewer,
                       json={"to_status": "rejected", "reason": "cross-project attempt"}).status_code == 404
    assert client.get(f"/api/v1/verification/{other_verification.json()['id']}",
                      headers=viewer).status_code == 404

    # Viewers can read their own project but cannot create or transition assumptions.
    assert client.get(f"/api/v1/remediations/{remediation_a['id']}/preconditions?component_id={component_a['id']}",
                      headers=viewer).status_code == 200
    assert client.get(f"/api/v1/assumptions/{assumption_id}/lifecycle", headers=viewer).status_code == 200
    assert client.get(f"/api/v1/verification/{verification.json()['id']}", headers=viewer).status_code == 200
    assert _create_assumption(client, viewer, remediation_a, component_a, incident_a).status_code == 403
    assert client.post(f"/api/v1/assumptions/{assumption_id}/lifecycle", headers=viewer,
                       json={"to_status": "rejected", "reason": "no"}).status_code == 403

    # Engineers can create and read, but only project admins can approve/reject.
    engineer_assumption = _create_assumption(client, engineer, remediation_a, component_a, incident_a)
    assert engineer_assumption.status_code == 201, engineer_assumption.text
    engineer_id = engineer_assumption.json()["id"]
    assert client.get(f"/api/v1/assumptions/{engineer_id}/lifecycle", headers=engineer).status_code == 200
    linked = client.post(f"/api/v1/assumptions/{engineer_id}/lifecycle", headers=engineer,
                         json={"to_status": "evidence_linked", "reason": "Sources attached"})
    assert linked.status_code == 200, linked.text
    assert client.post(f"/api/v1/assumptions/{engineer_id}/lifecycle", headers=engineer,
                       json={"to_status": "accepted", "reason": "attempt approval"}).status_code == 403
    assert client.post(f"/api/v1/assumptions/{engineer_id}/lifecycle", headers=engineer,
                       json={"to_status": "rejected", "reason": "attempt rejection"}).status_code == 403
    rejected = client.post(f"/api/v1/assumptions/{engineer_id}/lifecycle", headers=project_admin,
                           json={"to_status": "rejected", "reason": "Reviewed"})
    assert rejected.status_code == 200, rejected.text
    approval_case = _create_assumption(client, project_admin, remediation_a, component_a, incident_a)
    assert approval_case.status_code == 201, approval_case.text
    approved_id = approval_case.json()["id"]
    assert client.post(f"/api/v1/assumptions/{approved_id}/lifecycle", headers=project_admin,
                       json={"to_status": "evidence_linked", "reason": "Sources attached"}).status_code == 200
    approved = client.post(f"/api/v1/assumptions/{approved_id}/lifecycle", headers=project_admin,
                           json={"to_status": "accepted", "reason": "Reviewed"})
    assert approved.status_code == 200, approved.text

    # An organization admin without a membership also receives no implicit access.
    organization_id = client.get("/api/v1/auth/me", headers=owner_headers).json()["organization_id"]
    email = f"org-admin-{uuid4().hex[:8]}@example.com"
    from uuid import UUID
    with sessions() as db:
        db.add(User(organization_id=UUID(organization_id), email=email,
                    password_hash=hash_password(PASSWORD), role="admin"))
        db.commit()
    admin_token = client.post("/api/v1/auth/login", json={
        "organization_slug": slug, "email": email, "password": PASSWORD,
    }).json()["access_token"]
    unassigned_admin = {"Authorization": f"Bearer {admin_token}"}
    assert client.get("/api/v1/projects", headers=unassigned_admin).json() == []
    assert client.get(f"/api/v1/assumptions/{assumption_id}/lifecycle",
                      headers=unassigned_admin).status_code == 404


def test_cross_project_componentless_evidence_cannot_be_linked_or_used_for_architecture(postgres_api):
    client, _sessions = postgres_api
    _slug, headers = _workspace(client)
    project_a, project_b = _project(client, headers, "Alpha"), _project(client, headers, "Beta")
    component_a, incident_a, remediation_a = _setup_project_records(client, headers, project_a)
    _component_b, incident_b, _remediation_b = _setup_project_records(client, headers, project_b)
    evidence = client.post("/api/v1/evidence", headers=headers, json={
        "incident_id": incident_b["id"], "provider": "fixture", "source_ref": "fixture://beta",
        "evidence_type": "configuration", "payload": {"test": True},
        "observed_at": "2026-12-16T10:00:00Z", "authority": "synthetic", "environment": "test",
    })
    assert evidence.status_code == 201, evidence.text
    within_project_evidence = client.post("/api/v1/evidence", headers=headers, json={
        "incident_id": incident_a["id"], "provider": "fixture", "source_ref": "fixture://alpha",
        "evidence_type": "configuration", "payload": {"test": True},
        "observed_at": "2026-12-16T10:00:00Z", "authority": "synthetic", "environment": "test",
    })
    assert within_project_evidence.status_code == 201, within_project_evidence.text
    valid_assumption = _create_assumption(
        client, headers, remediation_a, component_a, incident_a,
        evidence_ids=[within_project_evidence.json()["id"]],
    )
    assert valid_assumption.status_code == 201, valid_assumption.text
    valid_architecture = client.post("/api/v1/architecture/events", headers=headers, json={
        "project_id": project_a["id"], "component_id": component_a["id"],
        "environment": "test", "region": None, "event_kind": "attribute_set",
        "valid_from": "2026-12-16T10:00:00Z",
        "evidence_id": within_project_evidence.json()["id"],
        "attribute_path": "test.value", "value": "ok",
    })
    # Linked synthetic evidence is valid provenance, but cannot establish a
    # production architecture fact.
    assert valid_architecture.status_code == 422, valid_architecture.text
    linked = _create_assumption(client, headers, remediation_a, component_a, incident_a,
                                evidence_ids=[evidence.json()["id"]])
    assert linked.status_code == 422
    architecture = client.post("/api/v1/architecture/events", headers=headers, json={
        "project_id": project_a["id"], "component_id": component_a["id"],
        "environment": "test", "region": None, "event_kind": "attribute_set",
        "valid_from": "2026-12-16T10:00:00Z", "evidence_id": evidence.json()["id"],
        "attribute_path": "test.value", "value": "ok",
    })
    assert architecture.status_code == 422


def test_cross_project_incident_does_not_count_toward_corroboration(postgres_api):
    client, sessions = postgres_api
    _slug, headers = _workspace(client)
    project_a, project_b = _project(client, headers, "Alpha"), _project(client, headers, "Beta")
    component_a, incident_a, remediation_a = _setup_project_records(client, headers, project_a)
    _component_b, incident_b, _remediation_b = _setup_project_records(client, headers, project_b)
    assumption = _create_assumption(client, headers, remediation_a, component_a, incident_a)
    assert assumption.status_code == 201, assumption.text
    assumption_id = assumption.json()["id"]
    # Simulate a legacy or malformed cross-project source row to ensure it is never counted.
    from uuid import UUID
    with sessions() as db:
        db.add(AssumptionSource(
            organization_id=UUID(assumption.json()["organization_id"]),
            assumption_id=UUID(assumption_id), incident_id=UUID(incident_b["id"]),
            source_ref=f"incident:{incident_b['id']}",
        ))
        db.commit()
    linked = client.post(f"/api/v1/assumptions/{assumption_id}/lifecycle", headers=headers,
                         json={"to_status": "evidence_linked", "reason": "Sources attached"})
    assert linked.status_code == 200, linked.text
    corroborated = client.post(f"/api/v1/assumptions/{assumption_id}/lifecycle", headers=headers,
                               json={"to_status": "corroborated", "reason": "Cross-project source must not count"})
    assert corroborated.status_code == 409


def test_direct_incident_ids_alone_cannot_corroborate_assumption(postgres_api):
    client, _sessions = postgres_api
    _slug, headers = _workspace(client)
    project = _project(client, headers, "DirectOnly")
    component, incident, remediation = _setup_project_records(client, headers, project)
    assumption = _create_assumption(client, headers, remediation, component, incident)
    assert assumption.status_code == 201, assumption.text
    assumption_id = assumption.json()["id"]
    linked = client.post(f"/api/v1/assumptions/{assumption_id}/lifecycle", headers=headers,
                         json={"to_status": "evidence_linked", "reason": "Incident reference only"})
    assert linked.status_code == 200
    corroborated = client.post(f"/api/v1/assumptions/{assumption_id}/lifecycle", headers=headers,
                               json={"to_status": "corroborated", "reason": "No evidence records"})
    assert corroborated.status_code == 409


def test_synthetic_evidence_cannot_corroborate_production_assumption(postgres_api):
    client, _sessions = postgres_api
    _slug, headers = _workspace(client)
    project = _project(client, headers, "SyntheticCorroboration")
    component, incident_a, remediation = _setup_project_records(client, headers, project)
    incident_b = client.post("/api/v1/incidents", headers=headers,
                             json={"project_id": project["id"], "title": "Second synthetic source"}).json()
    evidence_ids = []
    for incident in (incident_a, incident_b):
        evidence = client.post("/api/v1/evidence", headers=headers, json={
            "incident_id": incident["id"], "component_id": component["id"],
            "provider": "synthetic-fixture", "source_ref": f"fixture://{uuid4()}",
            "evidence_type": "configuration", "payload": {"observed": True},
            "observed_at": "2026-12-16T10:00:00Z", "authority": "synthetic",
            "environment": "test",
        })
        assert evidence.status_code == 201, evidence.text
        evidence_ids.append(evidence.json()["id"])
    assumption = _create_assumption(client, headers, remediation, component, incident_a,
                                    evidence_ids=evidence_ids)
    assert assumption.status_code == 201, assumption.text
    assumption_id = assumption.json()["id"]
    linked = client.post(f"/api/v1/assumptions/{assumption_id}/lifecycle", headers=headers,
                         json={"to_status": "evidence_linked", "reason": "Synthetic sources attached"})
    assert linked.status_code == 200
    corroborated = client.post(f"/api/v1/assumptions/{assumption_id}/lifecycle", headers=headers,
                               json={"to_status": "corroborated", "reason": "Synthetic-only evidence"})
    assert corroborated.status_code == 409


def test_distinct_records_from_one_provider_identity_are_not_independent(postgres_api):
    client, sessions = postgres_api
    _slug, headers = _workspace(client)
    project = _project(client, headers, "SingleProvider")
    component, incident_a, remediation = _setup_project_records(client, headers, project)
    incident_b = client.post("/api/v1/incidents", headers=headers,
                             json={"project_id": project["id"], "title": "Same provider second incident"}).json()
    observed_at = datetime.now(timezone.utc)
    organization_id = client.get("/api/v1/organizations/me", headers=headers).json()["id"]
    evidence_ids = []
    with sessions() as db:
        for incident in (incident_a, incident_b):
            row = EvidenceRecord(
                organization_id=UUID(organization_id),
                incident_id=UUID(incident["id"]), component_id=UUID(component["id"]),
                provider="connected-provider", source_ref=f"provider-ref://{uuid4()}",
                evidence_type="configuration", payload={"observed": True}, observed_at=observed_at,
                verified_at=observed_at, authority="authoritative", source_kind="provider",
                environment="test", source_metadata={"provider_connected": True,
                                                       "source_identity": "one-underlying-provider"},
            )
            db.add(row)
            db.flush()
            evidence_ids.append(str(row.id))
        db.commit()
    assumption = _create_assumption(client, headers, remediation, component, incident_a,
                                    evidence_ids=evidence_ids)
    assert assumption.status_code == 201, assumption.text
    assumption_id = assumption.json()["id"]
    linked = client.post(f"/api/v1/assumptions/{assumption_id}/lifecycle", headers=headers,
                         json={"to_status": "evidence_linked", "reason": "Same origin across incidents"})
    assert linked.status_code == 200
    corroborated = client.post(f"/api/v1/assumptions/{assumption_id}/lifecycle", headers=headers,
                               json={"to_status": "corroborated", "reason": "Duplicate source identity"})
    assert corroborated.status_code == 409


@pytest.mark.parametrize(
    ("evidence_incident_project", "evidence_component_project", "expected_status"),
    [
        ("target", "target", 409),
        ("target", "other", 409),
        ("target", None, 409),
        ("other", None, 409),
    ],
    ids=["same-project-both", "foreign-component", "same-project-incident-only", "foreign-incident"],
)
def test_evidence_corroboration_requires_consistent_project_ownership(
    postgres_api, evidence_incident_project, evidence_component_project, expected_status,
):
    client, sessions = postgres_api
    _slug, headers = _workspace(client)
    target_project, other_project = _project(client, headers, "Target"), _project(client, headers, "Other")
    target_component, target_incident, remediation = _setup_project_records(client, headers, target_project)
    other_component, other_incident, _ = _setup_project_records(client, headers, other_project)
    second_incident = client.post("/api/v1/incidents", headers=headers, json={
        "project_id": target_project["id"], "title": "Independent target incident",
    })
    assert second_incident.status_code == 201, second_incident.text
    assumption = _create_assumption(
        client, headers, remediation, target_component, second_incident.json(),
    )
    assert assumption.status_code == 201, assumption.text

    source_incident = target_incident if evidence_incident_project == "target" else other_incident
    source_component = (
        None if evidence_component_project is None
        else target_component if evidence_component_project == "target"
        else other_component
    )
    with sessions() as db:
        evidence = EvidenceRecord(
            organization_id=UUID(assumption.json()["organization_id"]),
            incident_id=UUID(source_incident["id"]),
            component_id=UUID(source_component["id"]) if source_component else None,
            provider="fixture", source_ref=f"fixture://corroboration/{uuid4()}",
            evidence_type="configuration", payload={"test": True},
            observed_at=datetime.now(timezone.utc), authority="synthetic", source_kind="synthetic",
            environment="test", source_metadata={},
        )
        db.add(evidence)
        db.flush()
        db.add(AssumptionSource(
            organization_id=UUID(assumption.json()["organization_id"]),
            assumption_id=UUID(assumption.json()["id"]), evidence_id=evidence.id,
            source_ref=evidence.source_ref,
        ))
        db.commit()

    assumption_id = assumption.json()["id"]
    linked = client.post(f"/api/v1/assumptions/{assumption_id}/lifecycle", headers=headers,
                         json={"to_status": "evidence_linked", "reason": "Sources attached"})
    assert linked.status_code == 200, linked.text
    corroborated = client.post(
        f"/api/v1/assumptions/{assumption_id}/lifecycle", headers=headers,
        json={"to_status": "corroborated", "reason": "Check evidence project ownership"},
    )
    assert corroborated.status_code == expected_status, corroborated.text
