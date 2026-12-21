import asyncio
from datetime import datetime, timezone
from uuid import uuid4

import pytest
from fastapi import HTTPException
from pydantic import SecretStr
from sqlalchemy import select

from backend import main
from backend.models import EvidenceRecord, OTLPIngestCredential
from backend.services.evidence import is_trusted_provider_evidence
from backend.services.otlp import decode_otlp_body, normalize_otlp


def test_otlp_trace_normalization_preserves_identity_and_time():
    organization_id, project_id = uuid4(), uuid4()
    result = normalize_otlp({"resourceSpans": [{"resource": {"attributes": [
        {"key": "service.name", "value": {"stringValue": "orders"}},
        {"key": "tracelens.organization.id", "value": {"stringValue": str(organization_id)}},
        {"key": "tracelens.project.id", "value": {"stringValue": str(project_id)}},
        {"key": "deployment.environment.name", "value": {"stringValue": "prod"}}]},
        "scopeSpans": [{"scope": {"name": "otel"}, "spans": [{"traceId": "abc", "spanId": "def",
        "startTimeUnixNano": "1000000000", "attributes": []}]}]}]}, "traces",
        organization_id=organization_id, project_id=project_id)
    record = result[0]
    assert record["service_name"] == "orders"
    assert record["resource"]["deployment.environment.name"] == "prod"
    assert record["timestamp"] == datetime.fromtimestamp(1, timezone.utc)
    assert record["trace_id"] == "abc"


def test_otlp_logs_preserve_severity_and_reject_missing_service():
    organization_id, project_id = uuid4(), uuid4()
    result = normalize_otlp({"resourceLogs": [{"resource": {"attributes": [
        {"key": "service.name", "value": {"stringValue": "billing"}},
        {"key": "tracelens.organization.id", "value": {"stringValue": str(organization_id)}}]}, "scopeLogs": [{"logRecords": [
        {"timeUnixNano": "2000000000", "severityNumber": 17, "severityText": "ERROR"}]}]}]}, "logs",
        organization_id=organization_id, project_id=project_id)
    assert result[0]["severity_text"] == "ERROR"
    assert result[0]["severity_number"] == 17
    with pytest.raises(ValueError, match="service.name"):
        normalize_otlp({"resourceSpans": [{"resource": {}, "scopeSpans": []}]}, "traces",
                       organization_id=organization_id, project_id=project_id)


def test_otlp_rejects_missing_time_and_client_scope_spoofing():
    organization_id, project_id = uuid4(), uuid4()
    no_time = {"resourceSpans": [{"resource": {"attributes": [
        {"key": "service.name", "value": {"stringValue": "orders"}}]},
        "scopeSpans": [{"spans": [{"traceId": "abc"}]}]}]}
    with pytest.raises(ValueError, match="timestamp is required"):
        normalize_otlp(no_time, "traces", organization_id=organization_id, project_id=project_id)
    spoofed = {"resourceSpans": [{"resource": {"attributes": [
        {"key": "service.name", "value": {"stringValue": "orders"}},
        {"key": "tracelens.project.id", "value": {"stringValue": str(uuid4())}}]},
        "scopeSpans": []}]}
    with pytest.raises(ValueError, match="does not match authenticated credential"):
        normalize_otlp(spoofed, "traces", organization_id=organization_id, project_id=project_id)


def test_otlp_metric_points_keep_individual_observation_times():
    organization_id, project_id = uuid4(), uuid4()
    result = normalize_otlp({"resourceMetrics": [{"resource": {"attributes": [
        {"key": "service.name", "value": {"stringValue": "orders"}}]},
        "scopeMetrics": [{"metrics": [{"name": "queue.depth", "gauge": {"dataPoints": [
            {"timeUnixNano": "1000000000", "asInt": "2"},
            {"timeUnixNano": "2000000000", "asInt": "3"},
        ]}}]}]}]}, "metrics", organization_id=organization_id, project_id=project_id)
    assert [item["timestamp"] for item in result] == [
        datetime.fromtimestamp(1, timezone.utc), datetime.fromtimestamp(2, timezone.utc),
    ]
    assert [item["data"]["gauge"]["dataPoints"][0]["asInt"] for item in result] == ["2", "3"]


def test_otlp_logs_use_observed_timestamp_when_event_timestamp_is_unset():
    organization_id, project_id = uuid4(), uuid4()
    timestamp = int(datetime.now(timezone.utc).timestamp() * 1_000_000_000)
    payload = {"resourceLogs": [{"resource": {"attributes": [
        {"key": "service.name", "value": {"stringValue": "orders"}},
    ]}, "scopeLogs": [{"logRecords": [{
        "timeUnixNano": "0", "observedTimeUnixNano": str(timestamp),
        "severityText": "INFO", "body": {"stringValue": "synthetic lab log"},
    }]}]}]}
    records = normalize_otlp(payload, "logs", organization_id=organization_id, project_id=project_id)
    assert len(records) == 1
    assert records[0]["timestamp"] == datetime.fromtimestamp(timestamp / 1_000_000_000, timezone.utc)


def test_otlp_protobuf_log_with_only_observed_timestamp_is_accepted():
    from opentelemetry.proto.collector.logs.v1 import logs_service_pb2

    organization_id, project_id = uuid4(), uuid4()
    timestamp = int(datetime.now(timezone.utc).timestamp() * 1_000_000_000)
    request = logs_service_pb2.ExportLogsServiceRequest()
    resource_logs = request.resource_logs.add()
    attribute = resource_logs.resource.attributes.add()
    attribute.key = "service.name"
    attribute.value.string_value = "orders"
    log_record = resource_logs.scope_logs.add().log_records.add()
    log_record.observed_time_unix_nano = timestamp
    log_record.severity_text = "INFO"
    log_record.body.string_value = "synthetic lab log"
    payload, response = decode_otlp_body(
        request.SerializeToString(), "logs", "application/x-protobuf",
    )
    records = normalize_otlp(payload, "logs", organization_id=organization_id, project_id=project_id)
    assert isinstance(response, logs_service_pb2.ExportLogsServiceResponse)
    assert records[0]["timestamp"] == datetime.fromtimestamp(timestamp / 1_000_000_000, timezone.utc)


def test_otlp_protobuf_decoder_preserves_json_model_and_response_type():
    from opentelemetry.proto.collector.trace.v1 import trace_service_pb2

    request = trace_service_pb2.ExportTraceServiceRequest()
    resource_spans = request.resource_spans.add()
    attr = resource_spans.resource.attributes.add()
    attr.key = "service.name"
    attr.value.string_value = "orders"
    scope = resource_spans.scope_spans.add()
    span = scope.spans.add()
    span.trace_id = bytes.fromhex(uuid4().hex)
    span.span_id = bytes.fromhex(uuid4().hex[:16])
    span.start_time_unix_nano = int(datetime.now(timezone.utc).timestamp() * 1_000_000_000) - 1_000_000_000
    decoded, response = decode_otlp_body(
        request.SerializeToString(), "traces", "application/x-protobuf",
    )
    assert decoded["resourceSpans"][0]["resource"]["attributes"][0]["key"] == "service.name"
    assert isinstance(response, trace_service_pb2.ExportTraceServiceResponse)
    with pytest.raises(ValueError, match="malformed OTLP protobuf"):
        decode_otlp_body(b"not-protobuf", "traces", "application/x-protobuf")


def test_otlp_http_endpoint_requires_project_credential():
    class Request:
        def __init__(self):
            self.headers = {}

        async def body(self):
            return b'{"resourceSpans": []}'

    with pytest.raises(HTTPException) as exc:
        asyncio.run(main.ingest_otlp("traces", Request(), db=None))
    assert exc.value.status_code == 401


def test_legacy_global_bearer_token_cannot_bypass_project_scope(monkeypatch):
    monkeypatch.setattr(main.settings, "app_env", "development")
    monkeypatch.setattr(main.settings, "otlp_ingest_token", SecretStr("collector-token"))

    class Request:
        def __init__(self):
            self.headers = {"authorization": "Bearer collector-token"}

        async def body(self):
            return b'{"resourceSpans": []}'

    class EmptyDatabase:
        def scalar(self, _statement):
            return None

    with pytest.raises(HTTPException) as exc:
        asyncio.run(main.ingest_otlp("traces", Request(), db=EmptyDatabase()))
    assert exc.value.status_code == 401


def test_authenticated_telemetry_query_returns_persisted_otlp_signals(postgres_api):
    client, _ = postgres_api
    suffix = uuid4().hex[:10]
    slug, email = f"otlp-{suffix}", f"otlp-{suffix}@example.com"
    client.post("/api/v1/auth/register", json={"organization_name": "OTLP test",
        "organization_slug": slug, "email": email, "password": "a-long-test-password-123"})
    token = client.post("/api/v1/auth/login", json={"organization_slug": slug,
        "email": email, "password": "a-long-test-password-123"}).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    project = client.post("/api/v1/projects", headers=headers,
                          json={"name": "OTLP", "slug": "otlp"}).json()
    component = client.post("/api/v1/components", headers=headers, json={
        "project_id": project["id"], "external_id": "otlp-service", "name": "OTLP service",
        "kind": "service", "environment": "test"}).json()
    org_id = client.get("/api/v1/organizations/me", headers=headers).json()["id"]
    credential = client.post("/api/v1/otlp-ingest-credentials", headers=headers, json={
        "project_id": project["id"], "name": "test-collector",
        "trust_classification": "production",
    })
    assert credential.status_code == 201, credential.text
    ingest_headers = {"Authorization": f"Bearer {credential.json()['credential']}"}
    timestamp = "1797422400000000000"  # 2026-12-16T12:00:00Z
    payloads = {
        "traces": {"resourceSpans": [{"resource": {"attributes": [
            {"key": "service.name", "value": {"stringValue": "otlp-service"}},
            {"key": "tracelens.organization.id", "value": {"stringValue": org_id}}]},
            "scopeSpans": [{"spans": [{"traceId": "trace-otlp", "startTimeUnixNano": timestamp}]}]}]},
        "metrics": {"resourceMetrics": [{"resource": {"attributes": [
            {"key": "service.name", "value": {"stringValue": "otlp-service"}},
            {"key": "tracelens.organization.id", "value": {"stringValue": org_id}}]},
            "scopeMetrics": [{"metrics": [{"name": "queue.depth", "timeUnixNano": timestamp}]}]}]},
        "logs": {"resourceLogs": [{"resource": {"attributes": [
            {"key": "service.name", "value": {"stringValue": "otlp-service"}},
            {"key": "tracelens.organization.id", "value": {"stringValue": org_id}}]},
            "scopeLogs": [{"logRecords": [{"body": {"stringValue": "persisted log"},
                                              "timeUnixNano": timestamp}]}]}]},
    }
    for signal, payload in payloads.items():
        response = client.post(f"/api/v1/otlp/v1/{signal}", json=payload, headers=ingest_headers)
        assert response.status_code == 200, response.text

    response = client.get(f"/api/v1/telemetry/components/{component['id']}", headers=headers,
                          params={"start": "2026-12-16T11:59:00Z", "end": "2026-12-16T12:01:00Z"})
    assert response.status_code == 200, response.text
    sources = response.json()["sources"]
    assert sources["otlp"]["status"] == "connected"
    assert sources["otlp"]["traces"][0]["traceID"] == "trace-otlp"
    assert sources["otlp"]["metrics"][0]["metric_name"] == "queue.depth"
    assert sources["otlp"]["logs"][0]["data"]["body"]["stringValue"] == "persisted log"
    assert all("evidence_id" not in item for item in sources["tempo"]["traces"])
    assert all("evidence_id" not in item for item in sources["prometheus"]["metrics"])
    assert all("evidence_id" not in item for item in sources["loki"]["streams"])
    assert all(item["organization_id"] == org_id and item["service_name"] == "otlp-service"
               for signal in ("traces", "metrics", "logs") for item in sources["otlp"][signal])
    outside_range = client.get(f"/api/v1/telemetry/components/{component['id']}", headers=headers,
                               params={"start": "2026-12-16T12:01:00Z", "end": "2026-12-16T12:02:00Z"})
    assert all(not outside_range.json()["sources"]["otlp"][signal]
               for signal in ("traces", "metrics", "logs"))


def _create_project_with_component(client, suffix):
    slug = f"otlp-scope-{suffix}"
    email = f"otlp-scope-{suffix}@example.com"
    registered = client.post("/api/v1/auth/register", json={
        "organization_name": "OTLP scope test", "organization_slug": slug,
        "email": email, "password": "a-long-test-password-123",
    })
    assert registered.status_code == 201, registered.text
    token = client.post("/api/v1/auth/login", json={
        "organization_slug": slug, "email": email, "password": "a-long-test-password-123",
    }).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    project = client.post("/api/v1/projects", headers=headers, json={
        "name": "OTLP", "slug": "otlp",
    }).json()
    component = client.post("/api/v1/components", headers=headers, json={
        "project_id": project["id"], "external_id": "orders", "name": "Orders",
        "kind": "service", "environment": "test",
    }).json()
    return headers, project, component


def _create_otlp_credential(client, headers, project, name, trust_classification="production"):
    return client.post("/api/v1/otlp-ingest-credentials", headers=headers, json={
        "project_id": project["id"], "name": name,
        "trust_classification": trust_classification,
    })


def _trace_payload(*, service="orders", org_id=None, project_id=None, synthetic=False,
                   fake_provider_connected=False, fake_source_identity=None, timestamp=None):
    timestamp = timestamp or str(int(datetime.now(timezone.utc).timestamp() * 1_000_000_000) - 1_000_000_000)
    attrs = [{"key": "service.name", "value": {"stringValue": service}},
             {"key": "deployment.environment.name", "value": {"stringValue": "test"}}]
    if org_id:
        attrs.append({"key": "tracelens.organization.id", "value": {"stringValue": org_id}})
    if project_id:
        attrs.append({"key": "tracelens.project.id", "value": {"stringValue": project_id}})
    if synthetic:
        attrs.append({"key": "tracelens.synthetic", "value": {"boolValue": True}})
    if fake_provider_connected:
        attrs.append({"key": "tracelens.provider_connected", "value": {"boolValue": True}})
    if fake_source_identity:
        attrs.append({"key": "tracelens.source_identity",
                      "value": {"stringValue": fake_source_identity}})
    return {"resourceSpans": [{"resource": {"attributes": attrs}, "scopeSpans": [{
        "spans": [{"traceId": uuid4().hex, "spanId": uuid4().hex[:16],
                   "startTimeUnixNano": timestamp}],
    }]}]}


def test_project_credentials_hash_expire_revoke_and_require_project_admin(postgres_api):
    client, sessions = postgres_api
    headers, project, _ = _create_project_with_component(client, uuid4().hex[:8])
    project_b = client.post("/api/v1/projects", headers=headers, json={
        "name": "Unassigned", "slug": "unassigned",
    }).json()
    created = _create_otlp_credential(client, headers, project, "collector")
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["trust_classification"] == "production"
    assert body["credential"].startswith("tl_otlp_")
    with sessions() as db:
        stored = db.get(OTLPIngestCredential, body["id"])
        assert stored is not None
        assert stored.token_hash != body["credential"]
        assert len(stored.token_hash) == 64
        from uuid import UUID
        assert stored.project_id == UUID(project["id"])

    # Project membership, rather than organization role, controls credential admin.
    from backend.models import ProjectMembership, User
    from backend.security import issue_token
    viewer = User(organization_id=project["organization_id"], email=f"viewer-{uuid4().hex}@example.com",
                  password_hash="unused", role="admin")
    with sessions() as db:
        db.add(viewer)
        db.flush()
        db.add(ProjectMembership(organization_id=project["organization_id"],
                                 project_id=project["id"], user_id=viewer.id, role="viewer"))
        viewer_token, _ = issue_token(viewer)
        db.commit()
    viewer_headers = {"Authorization": f"Bearer {viewer_token}"}
    denied = _create_otlp_credential(client, viewer_headers, project, "viewer-key")
    assert denied.status_code == 403
    denied_other_project = _create_otlp_credential(client, viewer_headers, project_b, "other-project-key")
    assert denied_other_project.status_code == 404
    denied_revoke = client.delete(f"/api/v1/otlp-ingest-credentials/{body['id']}",
                                  headers=viewer_headers)
    assert denied_revoke.status_code == 403

    ingest_headers = {"Authorization": f"Bearer {body['credential']}"}
    endpoint = "/api/v1/otlp/v1/traces"
    assert client.post(endpoint, json={"resourceSpans": []}, headers=ingest_headers).status_code == 200
    with sessions() as db:
        stored = db.get(OTLPIngestCredential, body["id"])
        from datetime import timedelta
        stored.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        db.commit()
    assert client.post(endpoint, json={"resourceSpans": []}, headers=ingest_headers).status_code == 401

    rotated = _create_otlp_credential(client, headers, project, "collector-rotated")
    assert rotated.status_code == 201
    revoked = client.delete(
        f"/api/v1/otlp-ingest-credentials/{rotated.json()['id']}", headers=headers,
    )
    assert revoked.status_code == 204
    assert client.post(endpoint, json={"resourceSpans": []}, headers={
        "Authorization": f"Bearer {rotated.json()['credential']}"}).status_code == 401


def test_project_scope_and_server_side_trust_classification(postgres_api):
    client, sessions = postgres_api
    headers, project, component = _create_project_with_component(client, uuid4().hex[:8])
    organization_id = project["organization_id"]
    prod = _create_otlp_credential(client, headers, project, "prod")
    synthetic = _create_otlp_credential(client, headers, project, "lab", "synthetic_lab")
    assert prod.status_code == synthetic.status_code == 201
    prod_secret, synthetic_secret = prod.json()["credential"], synthetic.json()["credential"]
    endpoint = "/api/v1/otlp/v1/traces"
    mismatch = client.post(endpoint, json=_trace_payload(org_id=str(uuid4())), headers={
        "Authorization": f"Bearer {prod_secret}"})
    assert mismatch.status_code == 400
    mismatch_project = client.post(endpoint, json=_trace_payload(project_id=str(uuid4())), headers={
        "Authorization": f"Bearer {prod_secret}"})
    assert mismatch_project.status_code == 400

    # Client metadata cannot promote synthetic data or choose its source identity.
    for secret, synthetic_flag, fake_connected, fake_identity in (
        (prod_secret, False, True, "spoofed-source"),
        (prod_secret, True, False, None),
        (synthetic_secret, False, True, "spoofed-source"),
    ):
        response = client.post(endpoint, json=_trace_payload(
            org_id=organization_id, project_id=project["id"], synthetic=synthetic_flag,
            fake_provider_connected=fake_connected, fake_source_identity=fake_identity,
        ), headers={"Authorization": f"Bearer {secret}"})
        assert response.status_code == 200, response.text
    with sessions() as db:
        records = list(db.scalars(select(EvidenceRecord).where(
            EvidenceRecord.component_id == component["id"], EvidenceRecord.provider == "otlp",
        )))
        assert len(records) == 3
        assert sum(is_trusted_provider_evidence(row) for row in records) == 1
        production = next(row for row in records if row.authority == "authoritative")
        synthetic_rows = [row for row in records if row.authority == "synthetic"]
        assert production.source_metadata["provider_connected"] is True
        assert production.source_metadata["source_identity"].startswith("otlp-project-credential:")
        assert production.source_metadata["source_identity"] != "spoofed-source"
        assert len(synthetic_rows) == 2
        assert all(row.verified_at is None and row.source_kind == "synthetic" for row in synthetic_rows)
        assert all(row.source_metadata["provider_connected"] is False for row in synthetic_rows)

    discovered = client.get(f"/api/v1/projects/{project['id']}/telemetry/services",
                            headers=headers)
    assert discovered.status_code == 200, discovered.text
    services = discovered.json()["services"]
    assert len(services) == 1
    assert services[0]["counts"]["traces"] == 1


def test_synthetic_lab_discovery_is_project_scoped_and_separate_from_provider_view(postgres_api):
    client, _sessions = postgres_api
    headers, project, _component = _create_project_with_component(client, uuid4().hex[:8])
    credential = _create_otlp_credential(client, headers, project, "synthetic-lab", "synthetic_lab")
    response = client.post("/api/v1/otlp/v1/traces", json=_trace_payload(
        org_id=project["organization_id"], project_id=project["id"],
    ), headers={"Authorization": f"Bearer {credential.json()['credential']}"})
    assert response.status_code == 200, response.text

    production = client.get(f"/api/v1/projects/{project['id']}/telemetry/services", headers=headers)
    synthetic = client.get(f"/api/v1/projects/{project['id']}/telemetry/synthetic-services", headers=headers)
    assert production.status_code == synthetic.status_code == 200
    assert production.json()["services"] == []
    assert synthetic.json()["status"] == "synthetic_with_data"
    assert len(synthetic.json()["services"]) == 1
    assert synthetic.json()["services"][0]["classification"] == "synthetic_lab"
    assert synthetic.json()["services"][0]["counts"]["traces"] == 1

    other_project = client.post("/api/v1/projects", headers=headers, json={
        "name": "Other Lab Project", "slug": f"other-lab-{uuid4().hex[:8]}",
    })
    assert other_project.status_code == 201
    other_view = client.get(
        f"/api/v1/projects/{other_project.json()['id']}/telemetry/synthetic-services",
        headers=headers,
    )
    assert other_view.status_code == 200
    assert other_view.json()["services"] == []


def test_otlp_project_credential_cannot_ingest_other_project_component(postgres_api):
    client, _ = postgres_api
    headers, project_a, _ = _create_project_with_component(client, uuid4().hex[:8])
    project_b = client.post("/api/v1/projects", headers=headers, json={
        "name": "Other", "slug": "other",
    }).json()
    client.post("/api/v1/components", headers=headers, json={
        "project_id": project_b["id"], "external_id": "other-orders", "name": "Other Orders",
        "kind": "service", "environment": "test",
    })
    credential = _create_otlp_credential(client, headers, project_a, "project-a")
    response = client.post("/api/v1/otlp/v1/traces", json=_trace_payload(service="other-orders"), headers={
        "Authorization": f"Bearer {credential.json()['credential']}"})
    assert response.status_code == 404
    # A resource project claim for B is rejected before service resolution.
    response = client.post("/api/v1/otlp/v1/traces", json=_trace_payload(project_id=project_b["id"]),
                           headers={"Authorization": f"Bearer {credential.json()['credential']}"})
    assert response.status_code == 400


def test_otlp_protobuf_trace_ingestion(postgres_api):
    from opentelemetry.proto.collector.trace.v1 import trace_service_pb2

    client, _ = postgres_api
    headers, project, _ = _create_project_with_component(client, uuid4().hex[:8])
    credential = _create_otlp_credential(client, headers, project, "protobuf")
    request = trace_service_pb2.ExportTraceServiceRequest()
    resource_spans = request.resource_spans.add()
    for key, value in (("service.name", "orders"),
                       ("deployment.environment.name", "test"),
                       ("tracelens.organization.id", project["organization_id"]),
                       ("tracelens.project.id", project["id"])):
        attribute = resource_spans.resource.attributes.add()
        attribute.key = key
        attribute.value.string_value = value
    span = resource_spans.scope_spans.add().spans.add()
    span.trace_id = bytes.fromhex(uuid4().hex)
    span.span_id = bytes.fromhex(uuid4().hex[:16])
    span.start_time_unix_nano = int(datetime.now(timezone.utc).timestamp() * 1_000_000_000) - 1_000_000_000
    response = client.post("/api/v1/otlp/v1/traces", content=request.SerializeToString(), headers={
        "Authorization": f"Bearer {credential.json()['credential']}",
        "Content-Type": "application/x-protobuf",
    })
    assert response.status_code == 200, response.text
    assert response.headers["content-type"] == "application/x-protobuf"
    parsed = trace_service_pb2.ExportTraceServiceResponse()
    parsed.ParseFromString(response.content)
    assert response.headers["x-tracelens-accepted"] == "1"
    malformed = client.post("/api/v1/otlp/v1/traces", content=b"not-protobuf", headers={
        "Authorization": f"Bearer {credential.json()['credential']}",
        "Content-Type": "application/x-protobuf",
    })
    assert malformed.status_code == 400
