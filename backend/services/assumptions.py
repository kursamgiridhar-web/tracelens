"""Creation and auditable lifecycle transitions for typed remediation assumptions."""

from datetime import datetime, timezone
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.models import (
    AssumptionLifecycleEvent,
    AssumptionSource,
    Component,
    EvidenceRecord,
    Incident,
    OperationalAssumption,
    Project,
    Remediation,
    User,
)
from backend.services.authorization import require_project_role
from backend.services.evidence import evidence_source_identity, is_trusted_provider_evidence


def create_remediation(
    db: Session, *, organization_id: UUID, project_id: UUID, title: str,
    strategy: str, root_cause_confidence: float | None,
    historical_success_rate: float | None,
) -> Remediation:
    project = db.scalar(select(Project).where(
        Project.id == project_id, Project.organization_id == organization_id
    ))
    if project is None:
        raise HTTPException(status_code=404, detail="Project not found")
    remediation = Remediation(
        organization_id=organization_id, project_id=project_id, title=title, strategy=strategy,
        root_cause_confidence=root_cause_confidence,
        historical_success_rate=historical_success_rate,
    )
    db.add(remediation)
    db.flush()
    return remediation


def create_assumption(
    db: Session, *, organization_id: UUID, actor: User, remediation_id: UUID,
    component_id: UUID, environment: str, region: str | None, precondition_key: str,
    origin: str, predicate_target: str, attribute_path: str | None,
    related_component_id: UUID | None, operator: str, expected: object,
    freshness_ttl_seconds: int, required: bool, evidence_ids: list[UUID],
    incident_ids: list[UUID],
) -> OperationalAssumption:
    remediation = db.scalar(select(Remediation).where(
        Remediation.id == remediation_id, Remediation.organization_id == organization_id
    ))
    component = db.scalar(select(Component).where(
        Component.id == component_id, Component.organization_id == organization_id
    ))
    if remediation is None or component is None or remediation.project_id != component.project_id:
        raise HTTPException(status_code=404, detail="Remediation or component not found")
    require_project_role(db, actor, remediation.project_id, "engineer")
    if related_component_id:
        related = db.scalar(select(Component.id).where(
            Component.id == related_component_id,
            Component.organization_id == organization_id,
            Component.project_id == remediation.project_id,
        ))
        if related is None:
            raise HTTPException(status_code=404, detail="Related component not found")
    assumption = OperationalAssumption(
        organization_id=organization_id, project_id=remediation.project_id,
        remediation_id=remediation_id, component_id=component_id,
        environment=environment, region=region, precondition_key=precondition_key,
        origin=origin, lifecycle_status="candidate", predicate_target=predicate_target,
        attribute_path=attribute_path, related_component_id=related_component_id,
        operator=operator, expected=expected, freshness_ttl_seconds=freshness_ttl_seconds,
        required=required,
    )
    db.add(assumption)
    db.flush()
    for incident_id in set(incident_ids):
        incident = db.scalar(select(Incident.id).where(
            Incident.id == incident_id, Incident.organization_id == organization_id,
            Incident.project_id == remediation.project_id,
        ))
        if incident is None:
            raise HTTPException(status_code=404, detail="Source incident not found")
        db.add(AssumptionSource(
            organization_id=organization_id, assumption_id=assumption.id,
            incident_id=incident_id, source_ref=f"incident:{incident_id}",
        ))
    for evidence_id in set(evidence_ids):
        evidence = db.scalar(select(EvidenceRecord).where(
            EvidenceRecord.id == evidence_id, EvidenceRecord.organization_id == organization_id
        ))
        if evidence is None:
            raise HTTPException(status_code=404, detail="Source evidence not found")
        evidence_component = db.get(Component, evidence.component_id) if evidence.component_id else None
        evidence_incident = db.get(Incident, evidence.incident_id) if evidence.incident_id else None
        if ((evidence_component and evidence_component.organization_id != organization_id)
                or (evidence_incident and evidence_incident.organization_id != organization_id)):
            raise HTTPException(status_code=422, detail="Source evidence ownership is inconsistent")
        evidence_project_ids = {
            item.project_id for item in (evidence_component, evidence_incident) if item is not None
        }
        if not evidence_project_ids or evidence_project_ids != {remediation.project_id}:
            raise HTTPException(status_code=422, detail="Source evidence must belong to the assumption project")
        if evidence.component_id not in (None, component_id):
            raise HTTPException(status_code=422, detail="Source evidence belongs to another component")
        if evidence.environment not in (None, environment) or evidence.region not in (None, region):
            raise HTTPException(status_code=422, detail="Source evidence scope differs from the precondition")
        db.add(AssumptionSource(
            organization_id=organization_id, assumption_id=assumption.id,
            evidence_id=evidence_id, source_ref=evidence.source_ref,
        ))
    if not evidence_ids and not incident_ids:
        raise HTTPException(status_code=422, detail="Every assumption requires at least one provenance source")
    db.add(AssumptionLifecycleEvent(
        organization_id=organization_id, assumption_id=assumption.id,
        from_status=None, to_status="candidate", actor_user_id=actor.id,
        reason="Assumption created with provenance",
    ))
    db.flush()
    return assumption


def transition_assumption(
    db: Session, *, organization_id: UUID, assumption_id: UUID, actor: User,
    to_status: str, reason: str,
) -> OperationalAssumption:
    assumption = db.scalar(select(OperationalAssumption).where(
        OperationalAssumption.id == assumption_id,
        OperationalAssumption.organization_id == organization_id,
    ))
    if assumption is None:
        raise HTTPException(status_code=404, detail="Assumption not found")
    minimum_role = "project_admin" if to_status in {"accepted", "rejected"} else "engineer"
    require_project_role(db, actor, assumption.project_id, minimum_role)
    current = assumption.lifecycle_status
    allowed = {
        "candidate": {"evidence_linked", "rejected"},
        "evidence_linked": {"corroborated", "accepted", "rejected"},
        "corroborated": {"accepted", "rejected"},
        "accepted": set(),
        "rejected": set(),
    }
    if to_status not in allowed.get(current, set()):
        raise HTTPException(status_code=409, detail=f"Invalid lifecycle transition: {current} -> {to_status}")
    sources = list(db.scalars(select(AssumptionSource).where(
        AssumptionSource.assumption_id == assumption.id,
        AssumptionSource.organization_id == organization_id,
    )))
    if to_status == "evidence_linked" and not sources:
        raise HTTPException(status_code=409, detail="Evidence or incident provenance is required")
    if to_status == "corroborated":
        known_at = db.scalar(select(func.clock_timestamp())) or datetime.now(timezone.utc)
        incident_sources: dict[UUID, set[str]] = {}
        for source in sources:
            if source.evidence_id:
                evidence = db.scalar(select(EvidenceRecord).where(
                    EvidenceRecord.id == source.evidence_id,
                    EvidenceRecord.organization_id == organization_id,
                ))
                if (evidence is None or not evidence.incident_id
                        or not is_trusted_provider_evidence(evidence, known_at=known_at)
                        or evidence.component_id != assumption.component_id
                        or evidence.environment != assumption.environment
                        or evidence.region != assumption.region):
                    continue
                incident = db.scalar(select(Incident).where(
                    Incident.id == evidence.incident_id,
                    Incident.organization_id == organization_id,
                    Incident.project_id == assumption.project_id,
                ))
                source_identity = evidence_source_identity(evidence)
                if incident is not None and source_identity:
                    incident_sources.setdefault(incident.id, set()).add(source_identity)
        independent_incident_pair = any(
            first_incident != second_incident and first_source != second_source
            for first_incident, first_sources in incident_sources.items()
            for second_incident, second_sources in incident_sources.items()
            for first_source in first_sources
            for second_source in second_sources
        )
        if not independent_incident_pair:
            raise HTTPException(
                status_code=409,
                detail="Corroboration requires trusted provider evidence from distinct incidents and source identities",
            )
    if to_status == "accepted" and assumption.origin == "implicit" and current != "corroborated":
        raise HTTPException(status_code=409, detail="Implicit assumptions must be corroborated before acceptance")
    assumption.lifecycle_status = to_status
    db.add(AssumptionLifecycleEvent(
        organization_id=organization_id, assumption_id=assumption.id,
        from_status=current, to_status=to_status, actor_user_id=actor.id, reason=reason,
    ))
    db.flush()
    return assumption
