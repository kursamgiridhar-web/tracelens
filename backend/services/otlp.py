"""Project-scoped OTLP decoding and trust-aware evidence persistence."""
from __future__ import annotations

import copy
import hashlib
import json
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.models import Component, EvidenceRecord, OTLPIngestCredential
from backend.services.evidence import record_provider_evidence, record_untrusted_evidence


def _value(value: dict[str, Any]) -> Any:
    for key in ("stringValue", "boolValue", "intValue", "doubleValue", "bytesValue",
                "arrayValue", "kvlistValue"):
        if key in value:
            return value[key]
    return value


def _attrs(items: list[dict[str, Any]]) -> dict[str, Any]:
    if not isinstance(items, list):
        raise TypeError("attributes must be an array")
    return {item["key"]: _value(item.get("value", {})) for item in items
            if isinstance(item, dict) and isinstance(item.get("key"), str)}


def _time(value: Any) -> datetime:
    if value is None or isinstance(value, bool):
        raise ValueError("OTLP observation timestamp is required")
    try:
        nanoseconds = int(value)
        if nanoseconds <= 0:
            raise ValueError("timestamp must be positive")
        timestamp = datetime.fromtimestamp(nanoseconds / 1_000_000_000, timezone.utc)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError("invalid OTLP Unix nanosecond timestamp") from exc
    if timestamp > datetime.now(timezone.utc):
        raise ValueError("OTLP observation timestamp is too far in the future")
    return timestamp


def _record_timestamp(record: dict[str, Any], signal: str) -> list[tuple[datetime, dict[str, Any]]]:
    if signal != "metrics":
        value = record.get("startTimeUnixNano") or record.get("timeUnixNano")
        # OTLP permits a log's event timestamp to be unset while its observed
        # timestamp is present. Preserve that source timestamp instead of
        # rejecting valid logs or inventing a current-time observation.
        if signal == "logs" and value in (None, 0, "0"):
            value = record.get("observedTimeUnixNano")
        return [(_time(value), record)]

    # Preserve each metric point as its own observation. Keeping all points in
    # one record would assign one timestamp to a potentially wide time range.
    metric_data_keys = {"gauge", "sum", "histogram", "exponentialHistogram", "summary"}
    for data_key, metric_data in record.items():
        if data_key not in metric_data_keys or not isinstance(metric_data, dict):
            continue
        points = metric_data.get("dataPoints")
        if isinstance(points, list) and points:
            output = []
            for point in points:
                if not isinstance(point, dict):
                    raise TypeError("OTLP metric data point must be an object")
                timestamp = _time(point.get("timeUnixNano") or point.get("startTimeUnixNano"))
                point_record = copy.deepcopy(record)
                point_record[data_key]["dataPoints"] = [point]
                output.append((timestamp, point_record))
            return output
    return [(_time(record.get("timeUnixNano") or record.get("startTimeUnixNano")), record)]


def normalize_otlp(payload: dict[str, Any], signal: str, *, organization_id: UUID,
                   project_id: UUID) -> list[dict[str, Any]]:
    roots = {"traces": ("resourceSpans", "scopeSpans", "spans"),
             "metrics": ("resourceMetrics", "scopeMetrics", "metrics"),
             "logs": ("resourceLogs", "scopeLogs", "logRecords")}
    if signal not in roots:
        raise ValueError("unsupported OTLP signal")
    root, scope_key, record_key = roots[signal]
    batches = payload.get(root)
    if not isinstance(batches, list):
        raise TypeError(f"{root} must be an array")
    output = []
    for batch in batches:
        if not isinstance(batch, dict):
            raise TypeError("resource batch must be an object")
        resource_block = batch.get("resource", {})
        if not isinstance(resource_block, dict):
            raise TypeError("resource must be an object")
        resource = _attrs(resource_block.get("attributes", []))
        service = resource.get("service.name")
        org = resource.get("tracelens.organization.id")
        project = resource.get("tracelens.project.id")
        if not isinstance(service, str) or not service.strip():
            raise ValueError("resource attributes require service.name")
        if org is not None and str(org) != str(organization_id):
            raise ValueError("tracelens.organization.id does not match authenticated credential")
        if project is not None and str(project) != str(project_id):
            raise ValueError("tracelens.project.id does not match authenticated credential")
        scopes = batch.get(scope_key, [])
        if not isinstance(scopes, list):
            raise TypeError(f"{scope_key} must be an array")
        for scope_entry in scopes:
            if not isinstance(scope_entry, dict):
                raise TypeError("OTLP scope entry must be an object")
            scope = scope_entry.get("scope", scope_entry.get("instrumentationLibrary", {}))
            records = scope_entry.get(record_key, [])
            if not isinstance(records, list):
                raise TypeError(f"{record_key} must be an array")
            for record in records:
                if not isinstance(record, dict):
                    raise TypeError("OTLP record must be an object")
                attributes = _attrs(record.get("attributes", []))
                for timestamp, observed_record in _record_timestamp(record, signal):
                    item = {"signal": signal, "organization_id": organization_id,
                            "project_id": project_id, "service_name": service,
                            "resource": resource, "scope": scope, "timestamp": timestamp,
                            "attributes": attributes, "data": observed_record}
                    if signal == "traces":
                        item.update(trace_id=record.get("traceId"), span_id=record.get("spanId"))
                    elif signal == "logs":
                        item.update(severity_number=record.get("severityNumber"),
                                    severity_text=record.get("severityText"))
                    else:
                        item.update(metric_name=record.get("name"), metric_type=next(
                            (key for key in ("gauge", "sum", "histogram", "exponentialHistogram", "summary")
                             if key in record), "unknown"))
                    output.append(item)
    return output


def _client_marks_synthetic(record: dict[str, Any]) -> bool:
    resource = record["resource"]
    attributes = record["attributes"]
    return (resource.get("tracelens.synthetic") is True or resource.get("synthetic") is True
            or attributes.get("tracelens.synthetic") is True
            or attributes.get("synthetic") is True)


def decode_otlp_body(body: bytes, signal: str, content_type: str) -> tuple[dict[str, Any], Any | None]:
    """Decode an OTLP/HTTP JSON or protobuf body and prepare the matching response type."""
    response_types = {
        "traces": ("opentelemetry.proto.collector.trace.v1.trace_service_pb2",
                   "ExportTraceServiceRequest", "ExportTraceServiceResponse"),
        "metrics": ("opentelemetry.proto.collector.metrics.v1.metrics_service_pb2",
                    "ExportMetricsServiceRequest", "ExportMetricsServiceResponse"),
        "logs": ("opentelemetry.proto.collector.logs.v1.logs_service_pb2",
                 "ExportLogsServiceRequest", "ExportLogsServiceResponse"),
    }
    if signal not in response_types:
        raise ValueError("unsupported OTLP signal")
    if content_type == "application/json":
        payload = json.loads(body)
        return payload, None
    if content_type not in {"application/x-protobuf", "application/protobuf"}:
        raise ValueError("OTLP content type must be JSON or protobuf")

    from importlib import import_module

    from google.protobuf.json_format import MessageToDict
    from google.protobuf.message import DecodeError

    module_path, request_name, response_name = response_types[signal]
    module = import_module(module_path)
    request_message = getattr(module, request_name)()
    try:
        request_message.ParseFromString(body)
    except DecodeError as exc:
        raise ValueError("malformed OTLP protobuf body") from exc
    return MessageToDict(request_message, preserving_proto_field_name=False), getattr(
        module, response_name,
    )()


def persist_otlp(db: Session, payload: dict[str, Any], signal: str, *,
                 credential: OTLPIngestCredential) -> int:
    records = normalize_otlp(
        payload, signal, organization_id=credential.organization_id,
        project_id=credential.project_id,
    )
    added = 0
    for record in records:
        org_id, project_id = record["organization_id"], record["project_id"]
        component = db.scalar(select(Component).where(
            Component.organization_id == org_id,
            Component.project_id == project_id,
            Component.external_id == record["service_name"],
        ))
        if component is None:
            raise LookupError("OTLP service is not registered in the authenticated project")
        emitted_environment = record["resource"].get("deployment.environment.name")
        if emitted_environment is not None and str(emitted_environment) != component.environment:
            raise ValueError("deployment.environment.name does not match registered service environment")
        emitted_region = record["resource"].get("cloud.region")
        if emitted_region is not None and str(emitted_region) != component.region:
            raise ValueError("cloud.region does not match registered service region")
        serialized = json.dumps(record["data"], sort_keys=True, separators=(",", ":"), default=str)
        source_identity = f"otlp-project-credential:{credential.id}"
        source_ref = hashlib.sha256(
            f"{signal}:{source_identity}:{record['service_name']}:{serialized}".encode(),
        ).hexdigest()
        existing = db.scalar(select(EvidenceRecord.id).where(
            EvidenceRecord.organization_id == org_id,
            EvidenceRecord.component_id == component.id,
            EvidenceRecord.provider == "otlp",
            EvidenceRecord.source_ref == source_ref,
        ))
        if existing is not None:
            continue
        observed_payload = {
            key: value.isoformat() if isinstance(value, datetime)
            else str(value) if isinstance(value, UUID) else value
            for key, value in record.items()
        }
        synthetic = (credential.trust_classification == "synthetic_lab"
                     or _client_marks_synthetic(record))
        metadata = {
            "protocol": "otlp-http",
            "signal": signal,
            "source_identity": source_identity,
        }
        if synthetic:
            lab_credential = credential.trust_classification == "synthetic_lab"
            metadata.update({
                "classification": "synthetic_lab_otlp" if lab_credential else "synthetic_otlp",
                "credential_classification": credential.trust_classification,
                "provider_connected": False,
            })
            record_untrusted_evidence(
                db, organization_id=org_id, component_id=component.id, provider="otlp",
                source_ref=source_ref, evidence_type=f"telemetry.{signal}",
                payload=observed_payload, observed_at=record["timestamp"], authority="synthetic",
                environment=component.environment, region=component.region,
                source_metadata=metadata,
            )
        else:
            metadata.update({"classification": "project_credential_provider", "provider_connected": True})
            record_provider_evidence(
                db, organization_id=org_id, component_id=component.id, provider="otlp",
                source_ref=source_ref, evidence_type=f"telemetry.{signal}",
                payload=observed_payload, observed_at=record["timestamp"],
                environment=component.environment, region=component.region,
                source_metadata=metadata,
            )
        added += 1
    db.commit()
    return added
