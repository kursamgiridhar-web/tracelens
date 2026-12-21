"""Append-only bi-temporal architecture ledger and deterministic reconstruction."""

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.models import ArchitectureEvent, Component, EvidenceRecord, Incident
from backend.services.evidence import is_trusted_provider_evidence

REMOVED = object()


@dataclass(frozen=True)
class ArchitectureScope:
    environment: str
    region: str | None


@dataclass(frozen=True)
class Assertion:
    value: Any
    event_id: UUID
    evidence_id: UUID
    valid_from: datetime
    sequence_no: int


@dataclass
class ArchitectureState:
    component_id: UUID
    scope: ArchitectureScope
    valid_time: datetime
    known_at: datetime
    attributes: dict[str, Assertion] = field(default_factory=dict)
    dependencies: dict[UUID, Assertion] = field(default_factory=dict)
    identity: Assertion | None = None
    conflicts: dict[str, list[UUID]] = field(default_factory=dict)
    event_ids: list[UUID] = field(default_factory=list)


def _key(event: ArchitectureEvent) -> tuple[str, str]:
    if event.event_kind in {"attribute_set", "attribute_removed"}:
        return "attribute", event.attribute_path or ""
    if event.event_kind in {"dependency_added", "dependency_removed"}:
        return "dependency", str(event.related_component_id)
    return "identity", "identity"


def _semantic_value(event: ArchitectureEvent) -> Any:
    if event.event_kind == "attribute_removed":
        return REMOVED
    if event.event_kind == "dependency_added":
        return True
    if event.event_kind == "dependency_removed":
        return False
    return event.value if event.event_kind == "attribute_set" else event.identity_value


def state_at(
    db: Session,
    *,
    organization_id: UUID,
    component_id: UUID,
    scope: ArchitectureScope,
    valid_time: datetime,
    known_at: datetime,
) -> ArchitectureState:
    """Reconstruct state as effective at valid_time using only records known by known_at."""
    if valid_time.tzinfo is None or known_at.tzinfo is None:
        raise ValueError("valid_time and known_at must be timezone-aware")
    component = db.scalar(select(Component.id).where(
        Component.id == component_id, Component.organization_id == organization_id
    ))
    if component is None:
        raise HTTPException(status_code=404, detail="Component not found")
    events = list(db.scalars(select(ArchitectureEvent).where(
        ArchitectureEvent.organization_id == organization_id,
        ArchitectureEvent.component_id == component_id,
        ArchitectureEvent.environment == scope.environment,
        ArchitectureEvent.region.is_(None) if scope.region is None else ArchitectureEvent.region == scope.region,
        ArchitectureEvent.valid_from <= valid_time,
        ArchitectureEvent.recorded_at <= known_at,
    ).order_by(ArchitectureEvent.valid_from, ArchitectureEvent.sequence_no)))

    eligible_events = []
    for event in events:
        evidence = db.scalar(select(EvidenceRecord).where(
            EvidenceRecord.id == event.evidence_id,
            EvidenceRecord.organization_id == organization_id,
        ))
        event_component = db.scalar(select(Component).where(
            Component.id == event.component_id, Component.organization_id == organization_id,
            Component.project_id == event.project_id,
        ))
        related_component = (db.scalar(select(Component).where(
            Component.id == event.related_component_id,
            Component.organization_id == organization_id,
            Component.project_id == event.project_id,
        )) if event.related_component_id else None)
        evidence_component = db.get(Component, evidence.component_id) if evidence and evidence.component_id else None
        evidence_incident = db.get(Incident, evidence.incident_id) if evidence and evidence.incident_id else None
        owner_projects = {
            owner.project_id for owner in (evidence_component, evidence_incident) if owner is not None
        }
        if (evidence is None or event_component is None
                or not is_trusted_provider_evidence(evidence, known_at=known_at)
                or evidence.environment != scope.environment or evidence.region != scope.region
                or (event.related_component_id is not None and related_component is None)
                or (evidence_component and evidence_component.id != component_id)
                or (evidence_incident and evidence_incident.project_id != event.project_id)
                or owner_projects != {event.project_id}):
            continue
        eligible_events.append(event)

    eligible_ids = {event.id for event in eligible_events}
    superseded_ids = {event.supersedes_event_id for event in eligible_events if event.supersedes_event_id}
    # An untrusted append-only migration may explicitly supersede an earlier
    # trusted assertion. Do not resurrect that assertion as current; leave the
    # affected value unknown until trusted evidence revalidates it.
    untrusted_superseded_ids = {
        event.supersedes_event_id for event in events
        if event.id not in eligible_ids and event.supersedes_event_id in eligible_ids
    }
    candidates = [event for event in eligible_events
                  if event.id not in superseded_ids and event.id not in untrusted_superseded_ids]
    grouped: dict[tuple[str, str], list[ArchitectureEvent]] = {}
    for event in candidates:
        grouped.setdefault(_key(event), []).append(event)

    state = ArchitectureState(component_id=component_id, scope=scope,
                              valid_time=valid_time, known_at=known_at,
                              event_ids=[event.id for event in eligible_events])
    for (kind, name), group in grouped.items():
        latest_time = max(event.valid_from for event in group)
        latest = [event for event in group if event.valid_from == latest_time]
        distinct_values = {
            "<removed>" if _semantic_value(event) is REMOVED else
            json.dumps(_semantic_value(event), sort_keys=True, default=str)
            for event in latest
        }
        if len(distinct_values) > 1:
            state.conflicts[f"{kind}:{name}"] = [event.id for event in latest]
            continue
        event = max(latest, key=lambda item: item.sequence_no)
        assertion = Assertion(_semantic_value(event), event.id, event.evidence_id,
                              event.valid_from, event.sequence_no)
        if kind == "attribute":
            state.attributes[name] = assertion
        elif kind == "dependency":
            state.dependencies[UUID(name)] = assertion
        else:
            state.identity = assertion
    return state


def current_state(
    db: Session,
    *,
    organization_id: UUID,
    component_id: UUID,
    scope: ArchitectureScope,
    at: datetime | None = None,
) -> ArchitectureState:
    now = at or db.scalar(select(func.clock_timestamp())) or datetime.now(timezone.utc)
    return state_at(db, organization_id=organization_id, component_id=component_id,
                    scope=scope, valid_time=now, known_at=now)


def append_event(
    db: Session,
    *,
    organization_id: UUID,
    project_id: UUID,
    component_id: UUID,
    scope: ArchitectureScope,
    event_kind: str,
    valid_from: datetime,
    evidence_id: UUID,
    actor_user_id: UUID | None,
    attribute_path: str | None = None,
    value: Any = None,
    related_component_id: UUID | None = None,
    identity_value: str | None = None,
    supersedes_event_id: UUID | None = None,
    note: str | None = None,
    allow_untrusted: bool = False,
) -> ArchitectureEvent:
    component = db.scalar(select(Component).where(
        Component.id == component_id, Component.project_id == project_id,
        Component.organization_id == organization_id,
    ))
    if component is None:
        raise HTTPException(status_code=404, detail="Component not found")
    evidence = db.scalar(select(EvidenceRecord).where(
        EvidenceRecord.id == evidence_id, EvidenceRecord.organization_id == organization_id,
    ))
    if evidence is None or evidence.component_id not in (None, component_id):
        raise HTTPException(status_code=422, detail="Evidence does not belong to this component and organization")
    evidence_component = db.get(Component, evidence.component_id) if evidence.component_id else None
    evidence_incident = db.get(Incident, evidence.incident_id) if evidence.incident_id else None
    if ((evidence_component and evidence_component.organization_id != organization_id)
            or (evidence_incident and evidence_incident.organization_id != organization_id)):
        raise HTTPException(status_code=422, detail="Evidence ownership is inconsistent")
    evidence_project_ids = {
        item.project_id for item in (evidence_component, evidence_incident) if item is not None
    }
    if not evidence_project_ids or evidence_project_ids != {project_id}:
        raise HTTPException(status_code=422, detail="Evidence must have unambiguous provenance in this project")
    if not allow_untrusted and not is_trusted_provider_evidence(evidence):
        raise HTTPException(status_code=422, detail="Architecture events require verified connected provider evidence")
    if evidence.environment not in (None, scope.environment) or evidence.region not in (None, scope.region):
        raise HTTPException(status_code=422, detail="Evidence scope does not match the architecture event")
    if related_component_id:
        related = db.scalar(select(Component.id).where(
            Component.id == related_component_id, Component.project_id == project_id,
            Component.organization_id == organization_id,
        ))
        if related is None:
            raise HTTPException(status_code=404, detail="Related component not found")
    if supersedes_event_id:
        prior = db.get(ArchitectureEvent, supersedes_event_id)
        if prior is None or prior.organization_id != organization_id or prior.component_id != component_id:
            raise HTTPException(status_code=404, detail="Superseded event not found")
        if prior.project_id != project_id or prior.environment != scope.environment or prior.region != scope.region:
            raise HTTPException(status_code=422, detail="Superseded event must have the same assertion scope and key")
        if event_kind in {"attribute_set", "attribute_removed"} and _key(prior) != (
            "attribute", attribute_path or ""
        ):
            raise HTTPException(status_code=422, detail="Superseded event must have the same attribute key")
        if event_kind in {"dependency_added", "dependency_removed"} and _key(prior) != (
            "dependency", str(related_component_id)
        ):
            raise HTTPException(status_code=422, detail="Superseded event must have the same dependency key")
        if event_kind == "identity_changed" and _key(prior)[0] != "identity":
            raise HTTPException(status_code=422, detail="Superseded event must be an identity event")

    record = ArchitectureEvent(
        organization_id=organization_id, project_id=project_id, component_id=component_id,
        environment=scope.environment, region=scope.region, event_kind=event_kind,
        attribute_path=attribute_path, value=value, related_component_id=related_component_id,
        identity_value=identity_value, valid_from=valid_from, evidence_id=evidence_id,
        actor_user_id=actor_user_id, supersedes_event_id=supersedes_event_id, note=note,
    )
    db.add(record)
    db.flush()
    return record
