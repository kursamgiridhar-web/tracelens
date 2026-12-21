"""Evidence ingestion primitives. Only normalized provider adapters can issue authority."""

import hashlib
import json
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.models import Component, EvidenceRecord, Incident


def _field(evidence: EvidenceRecord | Mapping[str, Any], name: str) -> Any:
    return evidence.get(name) if isinstance(evidence, Mapping) else getattr(evidence, name, None)


def _as_datetime(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value
    if isinstance(value, str):
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00"))
        except ValueError:
            return None
    return None


def is_trusted_provider_evidence(
    evidence: EvidenceRecord | Mapping[str, Any], *, known_at: datetime | None = None,
) -> bool:
    """Return whether evidence is a verified, connected provider observation.

    This deliberately fails closed: missing ``provider_connected`` metadata is not
    treated as proof of a provider connection. Legacy synthetic fixture labels are
    rejected even if their stored authority fields claim otherwise.
    """
    metadata = _field(evidence, "source_metadata")
    if not isinstance(metadata, Mapping):
        return False
    classification = str(metadata.get("classification", "")).strip().lower()
    if (
        _field(evidence, "authority") != "authoritative"
        or _field(evidence, "source_kind") != "provider"
        or metadata.get("provider_connected") is not True
        or metadata.get("simulation_only") is True
        or classification.startswith("synthetic")
    ):
        return False
    observed_at = _as_datetime(_field(evidence, "observed_at"))
    verified_at = _as_datetime(_field(evidence, "verified_at"))
    recorded_at = _as_datetime(_field(evidence, "recorded_at"))
    if (observed_at is None or verified_at is None or recorded_at is None
            or observed_at.tzinfo is None or verified_at.tzinfo is None
            or recorded_at.tzinfo is None or verified_at < observed_at):
        return False
    return known_at is None or (
        known_at.tzinfo is not None and recorded_at <= known_at and verified_at <= known_at
    )


def evidence_source_identity(evidence: EvidenceRecord | Mapping[str, Any]) -> str | None:
    """Return the configured origin identity, falling back to its provider name.

    ``source_ref`` identifies a record; it is not an independence identity.
    """
    metadata = _field(evidence, "source_metadata")
    explicit = metadata.get("source_identity") if isinstance(metadata, Mapping) else None
    value = explicit if isinstance(explicit, str) and explicit.strip() else _field(evidence, "provider")
    if not isinstance(value, str) or not value.strip():
        return None
    return value.strip().casefold()


def _content_hash(payload: dict[str, Any]) -> str:
    content = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def record_provider_evidence(
    db: Session,
    *,
    organization_id: UUID,
    component_id: UUID,
    provider: str,
    source_ref: str,
    evidence_type: str,
    payload: dict[str, Any],
    observed_at: datetime,
    environment: str,
    region: str | None,
    verified_at: datetime | None = None,
    source_metadata: dict[str, Any] | None = None,
    confidence: float | None = None,
    incident_id: UUID | None = None,
) -> EvidenceRecord:
    """Create evidence that a configured provider adapter has verified.

    This function is deliberately not exposed as an API input. Callers must be provider
    adapters in trusted server code; LLM output must use record_untrusted_evidence.
    """
    if provider.strip().lower() in {"llm", "language-model", "model-generated"}:
        raise ValueError("LLM output cannot be recorded as authoritative provider evidence")
    metadata = source_metadata or {}
    classification = str(metadata.get("classification", "")).strip().lower()
    if (metadata.get("provider_connected") is not True
            or metadata.get("simulation_only") is True
            or classification.startswith("synthetic")):
        raise ValueError("Provider evidence must confirm a connected non-synthetic provider source")
    component = db.scalar(select(Component).where(
        Component.id == component_id, Component.organization_id == organization_id
    ))
    if component is None:
        raise ValueError("Provider evidence component must belong to its organization")
    if incident_id and db.scalar(select(Incident.id).where(
        Incident.id == incident_id, Incident.organization_id == organization_id,
        Incident.project_id == component.project_id,
    )) is None:
        raise ValueError("Provider evidence incident must belong to its organization")
    verified = verified_at or db.scalar(select(func.clock_timestamp())) or datetime.now(timezone.utc)
    if verified.tzinfo is None or observed_at.tzinfo is None:
        raise ValueError("Evidence timestamps must be timezone-aware")
    if verified < observed_at:
        raise ValueError("Evidence cannot be verified before it was observed")
    record = EvidenceRecord(
        organization_id=organization_id,
        component_id=component_id,
        incident_id=incident_id,
        provider=provider,
        source_ref=source_ref,
        evidence_type=evidence_type,
        payload=payload,
        observed_at=observed_at,
        verified_at=verified,
        authority="authoritative",
        source_kind="provider",
        environment=environment,
        region=region,
        source_metadata=metadata,
        confidence=confidence,
        content_hash=_content_hash(payload),
    )
    db.add(record)
    db.flush()
    return record


def record_untrusted_evidence(
    db: Session,
    *,
    organization_id: UUID,
    component_id: UUID | None,
    provider: str,
    source_ref: str,
    evidence_type: str,
    payload: dict[str, Any],
    observed_at: datetime,
    authority: str = "unverified",
    environment: str | None = None,
    region: str | None = None,
    source_metadata: dict[str, Any] | None = None,
    incident_id: UUID | None = None,
) -> EvidenceRecord:
    if authority not in {"unverified", "synthetic"}:
        raise HTTPException(status_code=422, detail="Client-submitted evidence cannot claim authority")
    if incident_id:
        incident = db.scalar(select(Incident).where(
            Incident.id == incident_id, Incident.organization_id == organization_id
        ))
        if incident is None:
            raise HTTPException(status_code=404, detail="Incident not found")
        if component_id:
            component = db.scalar(select(Component).where(
                Component.id == component_id, Component.organization_id == organization_id
            ))
            if component is None:
                raise HTTPException(status_code=404, detail="Component not found")
            if component.project_id != incident.project_id:
                raise HTTPException(status_code=422, detail="Evidence incident and service must share a project")
    record = EvidenceRecord(
        organization_id=organization_id,
        incident_id=incident_id,
        component_id=component_id,
        provider=provider,
        source_ref=source_ref,
        evidence_type=evidence_type,
        payload=payload,
        observed_at=observed_at,
        authority=authority,
        source_kind="synthetic" if authority == "synthetic" else "human",
        environment=environment,
        region=region,
        source_metadata=source_metadata or {},
        content_hash=_content_hash(payload),
    )
    db.add(record)
    db.flush()
    return record
