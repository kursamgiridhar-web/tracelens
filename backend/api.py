import hashlib
import json
import logging
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import exists, func, literal_column, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.database import get_db
from backend.models import (
    Alert,
    AlertIngestKey,
    ArchitectureEvent,
    AssumptionLifecycleEvent,
    AssumptionSource,
    Component,
    EvidenceRecord,
    FollowUp,
    Incident,
    IncidentOutcome,
    IncidentOutcomeVersion,
    IncidentRelationship,
    IncidentRelationshipDecision,
    InvestigationJob,
    InvestigationRun,
    MemoryCorrectionProposal,
    MemoryCritique,
    MemoryRetentionJob,
    OperationalAssumption,
    Organization,
    OTLPIngestCredential,
    Project,
    ProjectInvitation,
    ProjectMembership,
    Remediation,
    RemediationAttempt,
    RemediationEffectivenessReview,
    RemediationExecutionDecision,
    RemediationExecutionReport,
    User,
    VerificationResult,
)
from backend.schemas import (
    AlertIngestCreate,
    AlertIngestKeyCreate,
    AlertIngestKeyResponse,
    AlertResponse,
    ArchitectureEventCreate,
    ArchitectureEventResponse,
    ArchitectureStateResponse,
    AssumptionCreate,
    AssumptionLifecycleResponse,
    AssumptionResponse,
    AssumptionTransitionRequest,
    ComponentCreate,
    ComponentResponse,
    EffectivenessReviewResponse,
    EvidenceCreate,
    EvidenceResponse,
    FollowUpCreate,
    FollowUpResponse,
    FollowUpUpdate,
    IncidentCreate,
    IncidentOutcomeCreate,
    IncidentOutcomeResponse,
    IncidentRelationshipCreate,
    IncidentRelationshipDecisionCreate,
    IncidentRelationshipDecisionResponse,
    IncidentRelationshipResponse,
    IncidentResponse,
    InvestigationCreate,
    InvestigationJobResponse,
    InvestigationResponse,
    LoginRequest,
    MemoryCorrectionDecision,
    MemoryCorrectionProposalCreate,
    MemoryCorrectionProposalResponse,
    MemoryCritiqueCreate,
    MemoryCritiqueResponse,
    MemoryRecallRequest,
    MemoryRecallResponse,
    MemoryVersionResponse,
    OrganizationResponse,
    OTLPIngestCredentialCreate,
    OTLPIngestCredentialResponse,
    ProjectCreate,
    ProjectInvitationAccept,
    ProjectInvitationCreate,
    ProjectInvitationResponse,
    ProjectMembershipResponse,
    ProjectResponse,
    RegisterRequest,
    RemediationAttemptCreate,
    RemediationAttemptResponse,
    RemediationCreate,
    RemediationExecutionDecisionCreate,
    RemediationExecutionDecisionResponse,
    RemediationExecutionReportCreate,
    RemediationExecutionReportResponse,
    RemediationResponse,
    SimulationInvestigationCreate,
    SimulationScenarioResponse,
    TokenResponse,
    VerificationRequest,
    VerificationResponse,
)
from backend.security import current_user, hash_password, issue_token, verify_password
from backend.services.architecture import (
    REMOVED,
    ArchitectureScope,
    append_event,
    current_state,
    state_at,
)
from backend.services.assumptions import (
    create_assumption,
    create_remediation,
    transition_assumption,
)
from backend.services.authorization import project_role, require_project_role, visible_project_ids
from backend.services.evidence import is_trusted_provider_evidence, record_untrusted_evidence
from backend.services.investigation import run_investigation
from backend.services.remediation_effectiveness import (
    collect_evaluation,
    evaluate_effectiveness,
    latest_report_and_decision,
)
from backend.services.simulation import (
    available_simulations,
    is_simulation_project,
    resolve_simulation,
)
from backend.services.telemetry import query_component_telemetry
from backend.services.verifier import verify_remediation

router = APIRouter(prefix="/api/v1")
logger = logging.getLogger(__name__)
alert_bearer = HTTPBearer(auto_error=False)


def _assumption_response(db: Session, assumption: OperationalAssumption) -> AssumptionResponse:
    response = AssumptionResponse.model_validate(assumption)
    sources = list(db.scalars(select(AssumptionSource).where(
        AssumptionSource.assumption_id == assumption.id,
        AssumptionSource.organization_id == assumption.organization_id,
    ).order_by(AssumptionSource.recorded_at, AssumptionSource.id)))
    return response.model_copy(update={"sources": [
        {"id": str(source.id), "evidence_id": str(source.evidence_id) if source.evidence_id else None,
         "incident_id": str(source.incident_id) if source.incident_id else None,
         "source_ref": source.source_ref, "recorded_at": source.recorded_at}
        for source in sources
    ]})


@router.get("/organizations/me", response_model=OrganizationResponse, tags=["organizations"])
def current_organization(user: User = Depends(current_user), db: Session = Depends(get_db)) -> Organization:
    organization = db.get(Organization, user.organization_id)
    if organization is None:
        raise HTTPException(status_code=404, detail="Organization not found")
    return organization


@router.get("/auth/me", tags=["auth"])
def current_user_profile(user: User = Depends(current_user)) -> dict[str, str]:
    return {"id": str(user.id), "organization_id": str(user.organization_id),
            "email": user.email, "role": user.role}


@router.post("/auth/register", response_model=OrganizationResponse, status_code=201, tags=["auth"])
def register(payload: RegisterRequest, db: Session = Depends(get_db)) -> Organization:
    organization = Organization(name=payload.organization_name, slug=payload.organization_slug)
    db.add(organization)
    try:
        db.flush()
        db.add(User(organization_id=organization.id, email=str(payload.email).lower(),
                    password_hash=hash_password(payload.password), role="admin"))
        db.commit()
        db.refresh(organization)
        return organization
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Organization slug is already registered") from exc


@router.post("/auth/login", response_model=TokenResponse, tags=["auth"])
def login(payload: LoginRequest, db: Session = Depends(get_db)) -> TokenResponse:
    user = db.scalar(select(User).join(Organization).where(
        Organization.slug == payload.organization_slug,
        User.email == str(payload.email).lower(),
    ))
    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid organization, email, or password",
                            headers={"WWW-Authenticate": "Bearer"})
    token, expires = issue_token(user)
    return TokenResponse(access_token=token, expires_in=expires)


@router.post("/projects", response_model=ProjectResponse, status_code=201, tags=["projects"])
def create_project(payload: ProjectCreate, user: User = Depends(current_user),
                   db: Session = Depends(get_db)) -> Project:
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Organization administrator role required")
    project = Project(organization_id=user.organization_id, name=payload.name, slug=payload.slug)
    db.add(project)
    try:
        db.flush()
        db.add(ProjectMembership(organization_id=user.organization_id, project_id=project.id,
                                 user_id=user.id, role="project_admin"))
        db.commit()
        db.refresh(project)
        return project
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Project slug already exists in this organization") from exc


@router.get("/projects", response_model=list[ProjectResponse], tags=["projects"])
def list_projects(user: User = Depends(current_user), db: Session = Depends(get_db)) -> list[Project]:
    return list(db.scalars(select(Project).where(Project.organization_id == user.organization_id,
                                                  Project.id.in_(visible_project_ids(db, user)))
                           .order_by(Project.name)))


@router.get("/projects/{project_id}/members", response_model=list[ProjectMembershipResponse], tags=["team"])
def list_project_members(project_id: UUID, user: User = Depends(current_user),
                         db: Session = Depends(get_db)) -> list[ProjectMembershipResponse]:
    require_project_role(db, user, project_id, "project_admin")
    rows = db.execute(select(ProjectMembership, User.email).join(User, User.id == ProjectMembership.user_id)
                      .where(ProjectMembership.organization_id == user.organization_id,
                             ProjectMembership.project_id == project_id)
                      .order_by(User.email))
    return [ProjectMembershipResponse(user_id=m.user_id, email=email, project_id=project_id, role=m.role)
            for m, email in rows]


@router.post("/projects/{project_id}/invitations", response_model=ProjectInvitationResponse,
             status_code=201, tags=["team"])
def create_project_invitation(project_id: UUID, payload: ProjectInvitationCreate,
                              user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    require_project_role(db, user, project_id, "project_admin")
    if payload.project_id != project_id:
        raise HTTPException(status_code=422, detail="Invitation project does not match route")
    if db.scalar(select(ProjectInvitation.id).where(
        ProjectInvitation.project_id == project_id, ProjectInvitation.email == str(payload.email).lower(),
        ProjectInvitation.accepted_at.is_(None), ProjectInvitation.expires_at > datetime.now(timezone.utc),
    )):
        raise HTTPException(status_code=409, detail="An active invitation already exists for this email")
    token = secrets.token_urlsafe(36)
    invitation = ProjectInvitation(
        organization_id=user.organization_id, project_id=project_id,
        email=str(payload.email).lower(), role=payload.role,
        token_hash=hashlib.sha256(token.encode()).hexdigest(),
        expires_at=datetime.now(timezone.utc).replace(microsecond=0) + timedelta(days=7),
        created_by=user.id,
    )
    db.add(invitation)
    db.commit()
    db.refresh(invitation)
    # The token is returned once for delivery by an organization's approved channel.
    return {"id": invitation.id, "email": invitation.email, "role": invitation.role,
            "project_id": project_id, "invitation_token": token, "expires_at": invitation.expires_at}


@router.post("/invitations/accept", status_code=204, tags=["team"])
def accept_project_invitation(payload: ProjectInvitationAccept, db: Session = Depends(get_db)) -> None:
    token_hash = hashlib.sha256(payload.invitation_token.encode()).hexdigest()
    invitation = db.scalar(select(ProjectInvitation).where(
        ProjectInvitation.token_hash == token_hash,
        ProjectInvitation.accepted_at.is_(None),
        ProjectInvitation.expires_at > datetime.now(timezone.utc),
    ).with_for_update())
    if invitation is None:
        raise HTTPException(status_code=404, detail="Invitation is invalid, expired, or already accepted")
    user = db.scalar(select(User).where(User.organization_id == invitation.organization_id,
                                        User.email == invitation.email).with_for_update())
    if user is None:
        user = User(organization_id=invitation.organization_id, email=invitation.email,
                    password_hash=hash_password(payload.password), role="member")
        db.add(user)
        db.flush()
    membership = ProjectMembership(organization_id=invitation.organization_id,
                                   project_id=invitation.project_id, user_id=user.id,
                                   role=invitation.role)
    db.add(membership)
    invitation.accepted_at = datetime.now(timezone.utc)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="User already has access to this project") from exc


@router.post("/alert-ingest-keys", response_model=AlertIngestKeyResponse,
             status_code=201, tags=["alerts"])
def create_alert_ingest_key(payload: AlertIngestKeyCreate, user: User = Depends(current_user),
                            db: Session = Depends(get_db)) -> dict:
    require_project_role(db, user, payload.project_id, "project_admin")
    raw_key = "tl_alert_" + secrets.token_urlsafe(36)
    record = AlertIngestKey(organization_id=user.organization_id, project_id=payload.project_id,
                            name=payload.name, key_hash=hashlib.sha256(raw_key.encode()).hexdigest(),
                            created_by=user.id)
    db.add(record)
    try:
        db.commit()
        db.refresh(record)
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="An ingest key with this name already exists") from exc
    return {"id": record.id, "project_id": record.project_id, "name": record.name,
            "ingest_key": raw_key, "created_at": record.created_at}


@router.post("/otlp-ingest-credentials", response_model=OTLPIngestCredentialResponse,
             status_code=201, tags=["telemetry"])
def create_otlp_ingest_credential(
    payload: OTLPIngestCredentialCreate,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> dict:
    require_project_role(db, user, payload.project_id, "project_admin")
    project = db.scalar(select(Project).where(
        Project.id == payload.project_id, Project.organization_id == user.organization_id,
    ))
    if project is None:
        raise HTTPException(status_code=404, detail="Project not found")
    raw = "tl_otlp_" + secrets.token_urlsafe(36)
    now = datetime.now(timezone.utc)
    record = OTLPIngestCredential(
        organization_id=project.organization_id,
        project_id=project.id,
        name=payload.name,
        token_hash=hashlib.sha256(raw.encode()).hexdigest(),
        trust_classification=payload.trust_classification,
        expires_at=now + timedelta(days=payload.expires_in_days),
        created_by=user.id,
    )
    db.add(record)
    try:
        db.commit()
        db.refresh(record)
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=409, detail="Credential name already exists for this project",
        ) from exc
    return {
        "id": record.id,
        "project_id": record.project_id,
        "name": record.name,
        "trust_classification": record.trust_classification,
        "credential": raw,
        "expires_at": record.expires_at,
        "created_at": record.created_at,
    }


@router.delete("/otlp-ingest-credentials/{credential_id}", status_code=204, tags=["telemetry"])
def revoke_otlp_ingest_credential(
    credential_id: UUID,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> None:
    record = db.scalar(select(OTLPIngestCredential).where(
        OTLPIngestCredential.id == credential_id,
        OTLPIngestCredential.organization_id == user.organization_id,
    ).with_for_update())
    if record is None:
        raise HTTPException(status_code=404, detail="OTLP credential not found")
    require_project_role(db, user, record.project_id, "project_admin")
    record.revoked_at = datetime.now(timezone.utc)
    db.commit()


@router.delete("/alert-ingest-keys/{key_id}", status_code=204, tags=["alerts"])
def revoke_alert_ingest_key(key_id: UUID, user: User = Depends(current_user),
                            db: Session = Depends(get_db)) -> None:
    record = db.scalar(select(AlertIngestKey).where(
        AlertIngestKey.id == key_id, AlertIngestKey.organization_id == user.organization_id,
    ).with_for_update())
    if record is None:
        raise HTTPException(status_code=404, detail="Alert ingest key not found")
    require_project_role(db, user, record.project_id, "project_admin")
    record.revoked_at = datetime.now(timezone.utc)
    db.commit()


@router.post("/alerts/ingest", response_model=AlertResponse, status_code=202, tags=["alerts"])
def ingest_alert(payload: AlertIngestCreate,
                 credentials: HTTPAuthorizationCredentials | None = Depends(alert_bearer),
                 db: Session = Depends(get_db)) -> Alert:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=401, detail="Alert ingest bearer key required")
    token_hash = hashlib.sha256(credentials.credentials.encode()).hexdigest()
    key = db.scalar(select(AlertIngestKey).where(
        AlertIngestKey.key_hash == token_hash, AlertIngestKey.revoked_at.is_(None),
    ))
    if key is None:
        raise HTTPException(status_code=401, detail="Invalid or revoked alert ingest key")
    component = db.scalar(select(Component).where(
        Component.id == payload.component_id, Component.project_id == key.project_id,
        Component.organization_id == key.organization_id,
    ))
    if component is None:
        raise HTTPException(status_code=404, detail="Component is outside this ingest key's project")
    existing = db.scalar(select(Alert).where(
        Alert.organization_id == key.organization_id, Alert.provider == key.name,
        Alert.external_id == payload.external_id,
    ).with_for_update())
    now = datetime.now(timezone.utc)
    if existing:
        existing.occurrence_count += 1
        existing.last_seen_at = now
        existing.payload = payload.payload
        if existing.status == "resolved":
            correlated = db.scalar(select(Alert).where(
                Alert.organization_id == key.organization_id,
                Alert.project_id == key.project_id,
                Alert.component_id == component.id,
                Alert.fingerprint == payload.fingerprint,
                Alert.status.in_(("active", "acknowledged")),
                Alert.id != existing.id,
            ).order_by(Alert.last_seen_at.desc()).limit(1).with_for_update())
            incident = db.get(Incident, correlated.incident_id) if correlated and correlated.incident_id else None
            if incident is None or incident.status == "resolved":
                incident = Incident(
                    organization_id=key.organization_id, project_id=key.project_id,
                    title=payload.title, description=payload.description, status="open",
                    occurred_at=payload.starts_at or now,
                )
                db.add(incident)
                db.flush()
            existing.status = "active"
            existing.incident_id = incident.id
        db.commit()
        db.refresh(existing)
        return existing

    correlated = db.scalar(select(Alert).where(
        Alert.organization_id == key.organization_id, Alert.project_id == key.project_id,
        Alert.component_id == component.id, Alert.fingerprint == payload.fingerprint,
        Alert.status.in_(("active", "acknowledged")),
    ).order_by(Alert.last_seen_at.desc()).limit(1).with_for_update())
    incident = db.get(Incident, correlated.incident_id) if correlated and correlated.incident_id else None
    if incident is None or incident.status == "resolved":
        incident = Incident(
            organization_id=key.organization_id, project_id=key.project_id,
            title=payload.title, description=payload.description, status="open",
            occurred_at=payload.starts_at or now,
        )
        db.add(incident)
        db.flush()
    record = Alert(
        organization_id=key.organization_id, project_id=key.project_id,
        component_id=component.id, incident_id=incident.id, provider=key.name,
        external_id=payload.external_id, fingerprint=payload.fingerprint,
        title=payload.title, description=payload.description, severity=payload.severity,
        status="active", occurrence_count=1, payload=payload.payload,
        last_seen_at=now,
    )
    db.add(record)
    if correlated:
        correlated.last_seen_at = now
    try:
        db.commit()
        db.refresh(record)
        return record
    except IntegrityError:
        # Provider retry raced another delivery. Re-read the idempotency row.
        db.rollback()
        winner = db.scalar(select(Alert).where(
            Alert.organization_id == key.organization_id, Alert.provider == key.name,
            Alert.external_id == payload.external_id,
        ).with_for_update())
        if winner is None:
            raise HTTPException(status_code=503, detail="Alert ingestion conflicted; retry safely")
        winner.occurrence_count += 1
        winner.last_seen_at = now
        db.commit()
        db.refresh(winner)
        return winner


@router.post("/alerts/alertmanager", status_code=202, tags=["alerts"])
def ingest_alertmanager(payload: dict,
                        credentials: HTTPAuthorizationCredentials | None = Depends(alert_bearer),
                        db: Session = Depends(get_db)) -> dict[str, int]:
    """Translate Alertmanager webhook groups into the existing incident workflow."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=401, detail="Alert ingest bearer key required")
    token_hash = hashlib.sha256(credentials.credentials.encode()).hexdigest()
    key = db.scalar(select(AlertIngestKey).where(
        AlertIngestKey.key_hash == token_hash, AlertIngestKey.revoked_at.is_(None),
    ))
    if key is None:
        raise HTTPException(status_code=401, detail="Invalid or revoked alert ingest key")
    alerts = payload.get("alerts")
    if not isinstance(alerts, list):
        raise HTTPException(status_code=422, detail="Alertmanager payload must include an alerts array")

    accepted = resolved = ignored = 0
    for item in alerts:
        if not isinstance(item, dict) or not isinstance(item.get("labels"), dict):
            raise HTTPException(status_code=422, detail="Each Alertmanager alert must include labels")
        labels = item["labels"]
        service_name = next((labels.get(name) for name in
                             ("service.name", "service_name", "service", "app") if labels.get(name)), None)
        if not service_name:
            raise HTTPException(status_code=422, detail="Alertmanager labels must identify a service")
        component = db.scalar(select(Component).where(
            Component.organization_id == key.organization_id,
            Component.project_id == key.project_id,
            (Component.external_id == service_name) | (Component.name == service_name),
        ))
        if component is None:
            raise HTTPException(status_code=422, detail=f"Unknown service in Alertmanager labels: {service_name}")
        fingerprint = str(item.get("fingerprint") or hashlib.sha256(
            json.dumps(labels, sort_keys=True, separators=(",", ":")).encode()).hexdigest())
        external_id = f"alertmanager:{fingerprint}"
        status = item.get("status", payload.get("status", "firing"))
        if status == "resolved":
            existing = db.scalar(select(Alert).where(
                Alert.organization_id == key.organization_id,
                Alert.provider == key.name,
                Alert.external_id == external_id,
            ).with_for_update())
            if existing is None:
                ignored += 1
                continue
            existing.status = "resolved"
            existing.last_seen_at = datetime.now(timezone.utc)
            existing.payload = {"alertmanager": item, "group": payload.get("groupLabels", {})}
            resolved += 1
            continue
        if status != "firing":
            raise HTTPException(status_code=422, detail="Alertmanager status must be firing or resolved")
        severity_label = str(labels.get("severity", "warning")).lower()
        severity = "critical" if severity_label in {"critical", "page", "fatal", "error"} else (
            "warning" if severity_label in {"warning", "warn"} else "info")
        annotations = item.get("annotations") if isinstance(item.get("annotations"), dict) else {}
        starts_at = item.get("startsAt")
        normalized = AlertIngestCreate(
            external_id=external_id,
            component_id=component.id,
            fingerprint=fingerprint,
            title=str(annotations.get("summary") or item.get("name") or labels.get("alertname") or "Alertmanager alert"),
            description=str(annotations.get("description") or annotations.get("message") or ""),
            severity=severity,
            starts_at=starts_at,
            payload={"alertmanager": item, "group": payload.get("groupLabels", {})},
        )
        ingest_alert(normalized, credentials, db)
        accepted += 1
    if accepted or resolved:
        db.commit()
    return {"accepted": accepted, "resolved": resolved, "ignored": ignored}


@router.get("/alerts", response_model=list[AlertResponse], tags=["alerts"])
def list_alerts(project_id: UUID, user: User = Depends(current_user),
                db: Session = Depends(get_db)) -> list[Alert]:
    project_role(db, user, project_id)
    return list(db.scalars(select(Alert).where(
        Alert.organization_id == user.organization_id, Alert.project_id == project_id,
    ).order_by(Alert.last_seen_at.desc()).limit(200)))


@router.post("/alerts/{alert_id}/{action}", response_model=AlertResponse, tags=["alerts"])
def update_alert(alert_id: UUID, action: str, user: User = Depends(current_user),
                 db: Session = Depends(get_db)) -> Alert:
    if action not in {"acknowledge", "resolve", "reopen"}:
        raise HTTPException(status_code=404, detail="Unsupported alert action")
    alert = db.scalar(select(Alert).where(Alert.id == alert_id,
                                          Alert.organization_id == user.organization_id).with_for_update())
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    require_project_role(db, user, alert.project_id, "engineer")
    if action == "acknowledge":
        alert.status = "acknowledged"
        alert.acknowledged_by = user.id
    elif action == "resolve":
        alert.status = "resolved"
    else:
        alert.status = "active"
    db.commit()
    db.refresh(alert)
    return alert


@router.get("/follow-ups", response_model=list[FollowUpResponse], tags=["follow-ups"])
def list_followups(project_id: UUID, user: User = Depends(current_user),
                   db: Session = Depends(get_db)) -> list[FollowUp]:
    project_role(db, user, project_id)
    return list(db.scalars(select(FollowUp).where(
        FollowUp.organization_id == user.organization_id, FollowUp.project_id == project_id,
    ).order_by(FollowUp.status, FollowUp.due_at.nulls_last(), FollowUp.created_at.desc()).limit(500)))


@router.post("/follow-ups", response_model=FollowUpResponse, status_code=201, tags=["follow-ups"])
def create_followup(payload: FollowUpCreate, user: User = Depends(current_user),
                    db: Session = Depends(get_db)) -> FollowUp:
    incident = db.scalar(select(Incident).where(
        Incident.id == payload.incident_id, Incident.organization_id == user.organization_id,
    ))
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    require_project_role(db, user, incident.project_id, "engineer")
    if (payload.assignee_id
        and db.scalar(select(ProjectMembership.id).where(
            ProjectMembership.project_id == incident.project_id,
            ProjectMembership.user_id == payload.assignee_id,
        )) is None
        and not db.scalar(select(User.id).where(
            User.id == payload.assignee_id,
            User.organization_id == user.organization_id,
            User.role == "admin",
        ))):
        raise HTTPException(status_code=422, detail="Assignee must belong to the project")
    followup = FollowUp(organization_id=user.organization_id, project_id=incident.project_id,
                        incident_id=incident.id, title=payload.title, description=payload.description,
                        assignee_id=payload.assignee_id, due_at=payload.due_at, created_by=user.id)
    db.add(followup)
    db.commit()
    db.refresh(followup)
    return followup


@router.patch("/follow-ups/{followup_id}", response_model=FollowUpResponse, tags=["follow-ups"])
def update_followup(followup_id: UUID, payload: FollowUpUpdate, user: User = Depends(current_user),
                    db: Session = Depends(get_db)) -> FollowUp:
    followup = db.scalar(select(FollowUp).where(
        FollowUp.id == followup_id, FollowUp.organization_id == user.organization_id,
    ).with_for_update())
    if followup is None:
        raise HTTPException(status_code=404, detail="Follow-up not found")
    require_project_role(db, user, followup.project_id, "engineer")
    for key, value in payload.model_dump(exclude_unset=True).items():
        setattr(followup, key, value)
    followup.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(followup)
    return followup


@router.post("/incidents", response_model=IncidentResponse, status_code=201, tags=["incidents"])
def create_incident(payload: IncidentCreate, user: User = Depends(current_user),
                    db: Session = Depends(get_db)) -> Incident:
    require_project_role(db, user, payload.project_id, "engineer")
    project = db.scalar(select(Project).where(Project.id == payload.project_id,
                                               Project.organization_id == user.organization_id))
    if project is None:
        raise HTTPException(status_code=404, detail="Project not found")
    incident = Incident(organization_id=user.organization_id, project_id=project.id,
                        title=payload.title, description=payload.description,
                        occurred_at=payload.occurred_at or datetime.now(timezone.utc))
    db.add(incident)
    db.commit()
    db.refresh(incident)
    return incident


@router.get("/incidents", response_model=list[IncidentResponse], tags=["incidents"])
def list_incidents(user: User = Depends(current_user), db: Session = Depends(get_db)) -> list[Incident]:
    return list(db.scalars(select(Incident).where(Incident.organization_id == user.organization_id,
                                                   Incident.project_id.in_(visible_project_ids(db, user)))
                           .order_by(Incident.created_at.desc()).limit(100)))


def _memory_snapshot(
    record: IncidentOutcome, source_run: InvestigationRun | None,
    architecture_context: dict[str, Any], incident: Incident, component: Component,
) -> dict[str, Any]:
    """Build the immutable version from confirmed fields and persisted provenance only."""
    report = source_run.report if source_run and isinstance(source_run.report, dict) else {}
    provenance = report.get("provenance") if isinstance(report.get("provenance"), dict) else {}
    evidence_ids = provenance.get("evidence_ids", [])
    return {
        "root_cause": record.root_cause,
        "remediation": record.remediation,
        "outcome": record.outcome,
        "lessons": record.lessons,
        "organization_id": str(record.organization_id),
        "project_id": str(record.project_id),
        "incident_id": str(record.incident_id),
        "component_id": str(record.component_id),
        "incident_title": incident.title,
        "component_external_id": component.external_id,
        "environment": component.environment,
        "region": component.region,
        "memory_scope": record.memory_scope,
        "source_investigation_run_id": str(source_run.id) if source_run else None,
        "evidence_references": [str(value) for value in evidence_ids if isinstance(value, (str, int))],
        "architecture_context": architecture_context,
        "confirmed_at": record.confirmed_at.isoformat() if record.confirmed_at else None,
        "trust_classification": "confirmed_production_incident_outcome",
    }


def _initial_retention_job_status(
    db: Session, record: IncidentOutcome, incident: Incident, component: Component,
) -> tuple[str, str | None]:
    from backend.config import get_settings

    if (record.confirmed_by is None or incident.status != "resolved"
            or incident.organization_id != record.organization_id
            or incident.project_id != record.project_id
            or component.organization_id != record.organization_id
            or component.project_id != record.project_id
            or record.memory_scope not in {"project", "organization"}
            or is_simulation_project(db, record.organization_id, record.project_id)):
        return "skipped", "outcome_ineligible"
    if not get_settings().hindsight_api_key:
        return "blocked", "hindsight_not_configured"
    return "queued", None


def _authoritative_retention_state(
    db: Session, record: IncidentOutcome,
) -> tuple[str, str | None, str | None]:
    """Return status/document/error from the outbox, with legacy fallback only when absent."""
    has_any_job = db.scalar(select(MemoryRetentionJob.id).where(
        MemoryRetentionJob.outcome_id == record.id,
    ).limit(1)) is not None
    if record.current_approved_memory_version is None:
        if has_any_job:
            return "reconciliation_required", None, "approved_version_missing"
        return record.memory_status, record.memory_id, record.memory_error
    job = db.scalar(select(MemoryRetentionJob).where(
        MemoryRetentionJob.outcome_id == record.id,
        MemoryRetentionJob.memory_version == record.current_approved_memory_version,
    ))
    if job is None:
        return "reconciliation_required", None, "approved_version_job_missing"
    return job.status, job.provider_document_id, job.last_error_code


def _outcome_response(db: Session, record: IncidentOutcome) -> IncidentOutcomeResponse:
    status, document_id, error_code = _authoritative_retention_state(db, record)
    data = IncidentOutcomeResponse.model_validate(record).model_dump()
    legacy_status = "retained" if status == "succeeded" else status
    if status == "blocked" and error_code == "hindsight_not_configured":
        legacy_status = "not_configured"
    data.update(
        memory_status=legacy_status, retention_status=status,
        current_approved_memory_version=record.current_approved_memory_version,
        memory_id=document_id, memory_error=error_code,
    )
    return IncidentOutcomeResponse.model_validate(data)


def _memory_version_response(
    db: Session, outcome: IncidentOutcome, version: IncidentOutcomeVersion, user: User,
) -> MemoryVersionResponse:
    job = db.scalar(select(MemoryRetentionJob).where(
        MemoryRetentionJob.outcome_id == outcome.id,
        MemoryRetentionJob.memory_version == version.version,
    ))
    return MemoryVersionResponse(
        outcome_id=outcome.id, memory_version=version.version,
        is_current=outcome.current_approved_memory_version == version.version,
        review_status=version.review_status, snapshot=version.snapshot,
        source_investigation_run_id=version.source_investigation_run_id,
        source_correction_proposal_id=version.source_correction_proposal_id,
        actor_user_id=version.actor_user_id, change_reason=version.change_reason,
        created_at=version.created_at,
        retention_status=job.status if job else "reconciliation_required",
        retention_error_code=job.last_error_code if job else "retention_job_missing",
        can_request_critique=project_role(db, user, outcome.project_id) in {"engineer", "project_admin"},
        can_submit_correction=project_role(db, user, outcome.project_id) in {"engineer", "project_admin"},
        can_review_correction=project_role(db, user, outcome.project_id) == "project_admin",
    )


def _proposal_response(
    db: Session, proposal: MemoryCorrectionProposal, user: User,
) -> MemoryCorrectionProposalResponse:
    base = db.scalar(select(IncidentOutcomeVersion).where(
        IncidentOutcomeVersion.outcome_id == proposal.outcome_id,
        IncidentOutcomeVersion.organization_id == proposal.organization_id,
        IncidentOutcomeVersion.project_id == proposal.project_id,
        IncidentOutcomeVersion.version == proposal.base_version,
    ))
    base_snapshot = base.snapshot if base and isinstance(base.snapshot, dict) else {}
    proposed = proposal.proposed_snapshot if isinstance(proposal.proposed_snapshot, dict) else {}
    change_set = {
        key: {"before": base_snapshot.get(key), "after": proposed.get(key)}
        for key in ("root_cause", "remediation", "outcome", "lessons", "memory_scope")
        if base_snapshot.get(key) != proposed.get(key)
    }
    job = None
    if proposal.resulting_version is not None:
        job = db.scalar(select(MemoryRetentionJob).where(
            MemoryRetentionJob.outcome_id == proposal.outcome_id,
            MemoryRetentionJob.memory_version == proposal.resulting_version,
        ))
    return MemoryCorrectionProposalResponse(
        id=proposal.id, organization_id=proposal.organization_id, project_id=proposal.project_id,
        outcome_id=proposal.outcome_id, base_version=proposal.base_version,
        proposed_snapshot=proposal.proposed_snapshot, change_set=change_set,
        change_reason=proposal.change_reason,
        critique_id=proposal.critique_id, submitted_by=proposal.submitted_by,
        reviewed_by=proposal.reviewed_by, submitted_at=proposal.submitted_at,
        decided_at=proposal.decided_at, decision_reason=proposal.decision_reason,
        resulting_version=proposal.resulting_version, status=proposal.status,
        retention_status=job.status if job else None,
        retention_error_code=job.last_error_code if job else None,
        can_review_correction=project_role(db, user, proposal.project_id) == "project_admin",
    )


def _confirmed_investigation_context(
    run: InvestigationRun, incident: Incident, component: Component,
) -> dict[str, Any]:
    """Read the original persisted snapshot; never reconstruct it at confirmation time."""
    unknown = {"status": "unknown", "reason": "persisted_snapshot_missing_or_incomplete"}
    report = run.report if isinstance(run.report, dict) else {}
    context = report.get("architecture_context")
    if not isinstance(context, dict):
        return unknown
    expected_scope = {
        "organization_id": str(run.organization_id),
        "project_id": str(run.project_id),
        "incident_id": str(run.incident_id),
        "component_id": str(run.component_id),
        "environment": component.environment,
        "region": component.region,
    }
    if (run.organization_id != incident.organization_id or run.project_id != incident.project_id
            or run.incident_id != incident.id or run.component_id != component.id):
        return {"status": "unknown", "reason": "investigation_run_scope_mismatch"}
    snapshot = context.get("snapshot")
    if (context.get("status") != "historical" or context.get("mode") != "historical_incident"
            or not isinstance(snapshot, dict)
            or not isinstance(snapshot.get("attributes"), dict)
            or not isinstance(snapshot.get("dependencies"), list)
            or not isinstance(snapshot.get("conflicts"), dict)
            or not isinstance(snapshot.get("event_ids"), list)
            or not all(isinstance(event_id, str) for event_id in snapshot["event_ids"])):
        return unknown
    if context.get("scope") != expected_scope:
        return {"status": "unknown", "reason": "persisted_snapshot_scope_mismatch"}
    try:
        valid_time = datetime.fromisoformat(str(context["valid_time"]).replace("Z", "+00:00"))
        known_at = datetime.fromisoformat(str(context["known_at"]).replace("Z", "+00:00"))
    except (KeyError, TypeError, ValueError):
        return unknown
    occurred_at = incident.occurred_at
    if (valid_time.tzinfo is None or known_at.tzinfo is None or occurred_at is None
            or occurred_at.tzinfo is None or valid_time != occurred_at or known_at < valid_time):
        return {"status": "unknown", "reason": "persisted_snapshot_time_mismatch"}
    return {
        "status": "historical", "reason": None,
        "source_investigation_run_id": str(run.id),
        "valid_time": context["valid_time"], "known_at": context["known_at"],
        "scope": expected_scope, "snapshot": snapshot,
    }


def _source_investigation_run(
    db: Session, user: User, incident: Incident, component: Component,
    requested_id: UUID | None,
) -> InvestigationRun | None:
    """Use an explicit run, or the sole exact match; never choose among multiple runs."""
    if requested_id is not None:
        run = db.scalar(select(InvestigationRun).where(
            InvestigationRun.id == requested_id,
            InvestigationRun.organization_id == user.organization_id,
        ).with_for_update())
        if run is None:
            return None
        if (run.project_id != incident.project_id or run.incident_id != incident.id
                or run.component_id != component.id):
            raise HTTPException(status_code=404, detail="Investigation not found for this incident scope")
        return run if run.status == "completed" else None

    matches = list(db.scalars(select(InvestigationRun).where(
        InvestigationRun.organization_id == user.organization_id,
        InvestigationRun.project_id == incident.project_id,
        InvestigationRun.incident_id == incident.id,
        InvestigationRun.component_id == component.id,
        InvestigationRun.status == "completed",
    ).order_by(InvestigationRun.created_at.desc(), InvestigationRun.id).limit(2)))
    return matches[0] if len(matches) == 1 else None


@router.post("/incidents/{incident_id}/resolve", response_model=IncidentOutcomeResponse,
             status_code=201, tags=["incidents"])
def resolve_incident(incident_id: UUID, payload: IncidentOutcomeCreate,
                     user: User = Depends(current_user), db: Session = Depends(get_db)) -> IncidentOutcome:
    incident = db.scalar(select(Incident).where(
        Incident.id == incident_id, Incident.organization_id == user.organization_id
    ).with_for_update())
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    require_project_role(db, user, incident.project_id, "engineer")
    if is_simulation_project(db, user.organization_id, incident.project_id):
        raise HTTPException(status_code=409, detail="Simulation incidents cannot be resolved through production memory paths")
    if incident.status == "resolved":
        raise HTTPException(status_code=409, detail="Incident is already resolved")
    component = db.scalar(select(Component).where(
        Component.id == payload.component_id, Component.organization_id == user.organization_id,
        Component.project_id == incident.project_id,
    ))
    if component is None:
        raise HTTPException(status_code=404, detail="Component not found")
    source_run = _source_investigation_run(
        db, user, incident, component, payload.source_investigation_run_id,
    )
    record = IncidentOutcome(
        organization_id=user.organization_id, project_id=incident.project_id,
        incident_id=incident.id, component_id=component.id, confirmed_by=user.id,
        root_cause=payload.root_cause, remediation=payload.remediation,
        outcome=payload.outcome, lessons=payload.lessons,
        memory_status="pending",
        memory_scope="organization" if payload.share_organization_wide else "project",
    )
    if payload.share_organization_wide:
        require_project_role(db, user, incident.project_id, "project_admin")
    incident.status = "resolved"
    db.add(record)
    try:
        db.flush()
        architecture_context = (
            _confirmed_investigation_context(source_run, incident, component)
            if source_run is not None else {
                "status": "unknown", "reason": "no_verified_source_investigation_run",
            }
        )
        if source_run is not None:
            report = dict(source_run.report) if isinstance(source_run.report, dict) else {}
            existing_confirmation = report.get("outcome_confirmation")
            if (isinstance(existing_confirmation, dict)
                    and existing_confirmation.get("outcome_id") != str(record.id)):
                raise HTTPException(status_code=409, detail="Investigation is already associated with an outcome")
            report["outcome_confirmation"] = {
                "outcome_id": str(record.id),
                "source_investigation_run_id": str(source_run.id),
                "confirmed_by": str(user.id),
                "confirmed_at": record.confirmed_at.isoformat(),
                "architecture_context": architecture_context,
            }
            source_run.report = report
        version = IncidentOutcomeVersion(
            outcome_id=record.id, version=1,
            organization_id=record.organization_id, project_id=record.project_id,
            source_investigation_run_id=source_run.id if source_run else None,
            snapshot=_memory_snapshot(record, source_run, architecture_context, incident, component),
            review_status="approved", change_reason="initial confirmed outcome",
            actor_user_id=user.id,
        )
        db.add(version)
        # The database trigger validates the pointer immediately. Flush the
        # approved version first so PostgreSQL can see it before the pointer
        # UPDATE, while keeping every write in this transaction.
        db.flush()
        record.current_approved_memory_version = 1
        db.flush()
        job_status, error_code = _initial_retention_job_status(db, record, incident, component)
        db.add(MemoryRetentionJob(
            outcome_id=record.id, memory_version=1,
            organization_id=record.organization_id, project_id=record.project_id,
            status=job_status, attempt_count=0, last_error_code=error_code,
            available_at=datetime.now(timezone.utc),
        ))
        db.commit()
        db.refresh(record)
    except HTTPException:
        db.rollback()
        raise
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Incident outcome was already recorded") from exc
    db.refresh(record)
    return _outcome_response(db, record)


@router.get("/outcomes", response_model=list[IncidentOutcomeResponse], tags=["memory"])
def list_outcomes(user: User = Depends(current_user), db: Session = Depends(get_db)) -> list[IncidentOutcomeResponse]:
    records = list(db.scalars(select(IncidentOutcome).where(
        IncidentOutcome.organization_id == user.organization_id,
        IncidentOutcome.project_id.in_(visible_project_ids(db, user)),
    ).order_by(IncidentOutcome.confirmed_at.desc()).limit(200)))
    return [_outcome_response(db, record) for record in records]


@router.get("/outcomes/{outcome_id}", response_model=IncidentOutcomeResponse, tags=["memory"])
def get_outcome(outcome_id: UUID, user: User = Depends(current_user),
                db: Session = Depends(get_db)) -> IncidentOutcomeResponse:
    record = db.scalar(select(IncidentOutcome).where(
        IncidentOutcome.id == outcome_id, IncidentOutcome.organization_id == user.organization_id,
    ))
    if record is None or record.project_id not in visible_project_ids(db, user):
        raise HTTPException(status_code=404, detail="Outcome not found")
    return _outcome_response(db, record)


@router.post("/outcomes/{outcome_id}/retain", response_model=IncidentOutcomeResponse, tags=["memory"])
def retry_outcome_retention(outcome_id: UUID, user: User = Depends(current_user),
                            db: Session = Depends(get_db)) -> IncidentOutcomeResponse:
    record = db.scalar(select(IncidentOutcome).where(
        IncidentOutcome.id == outcome_id, IncidentOutcome.organization_id == user.organization_id
    ).with_for_update())
    if record is None:
        raise HTTPException(status_code=404, detail="Outcome not found")
    require_project_role(db, user, record.project_id, "engineer")
    if is_simulation_project(db, user.organization_id, record.project_id):
        raise HTTPException(status_code=409, detail="Simulation outcomes cannot be retained as production memories")
    if record.current_approved_memory_version is None:
        raise HTTPException(status_code=409, detail="Approved memory version requires reconciliation")
    version = db.scalar(select(IncidentOutcomeVersion).where(
        IncidentOutcomeVersion.outcome_id == record.id,
        IncidentOutcomeVersion.version == record.current_approved_memory_version,
    ))
    if version is None:
        raise HTTPException(status_code=409, detail="Approved memory version requires reconciliation")
    job = db.scalar(select(MemoryRetentionJob).where(
        MemoryRetentionJob.outcome_id == record.id,
        MemoryRetentionJob.memory_version == record.current_approved_memory_version,
    ).with_for_update())
    if job is None:
        existing = db.scalar(select(MemoryRetentionJob.id).where(
            MemoryRetentionJob.outcome_id == record.id,
        ))
        if existing is not None:
            raise HTTPException(status_code=409, detail="Retention job requires reconciliation")
        incident = db.get(Incident, record.incident_id)
        component = db.get(Component, record.component_id)
        if incident is None or component is None:
            raise HTTPException(status_code=409, detail="Outcome provenance requires reconciliation")
        status, error_code = _initial_retention_job_status(db, record, incident, component)
        job = MemoryRetentionJob(
            outcome_id=record.id, memory_version=record.current_approved_memory_version,
            organization_id=record.organization_id, project_id=record.project_id,
            status=status, attempt_count=0, last_error_code=error_code,
            available_at=datetime.now(timezone.utc),
        )
        db.add(job)
    elif job.status in {"failed", "retry_wait", "blocked"}:
        if job.status == "blocked":
            incident = db.get(Incident, record.incident_id)
            component = db.get(Component, record.component_id)
            if incident is None or component is None:
                raise HTTPException(status_code=409, detail="Outcome provenance requires reconciliation")
            status, error_code = _initial_retention_job_status(db, record, incident, component)
            job.status, job.last_error_code = status, error_code
            if status != "queued":
                db.commit()
                return _outcome_response(db, record)
        else:
            job.status = "queued"
            job.available_at = datetime.now(timezone.utc)
            job.last_error_code = None
        job.attempt_count = 0
        job.lease_owner = None
        job.lease_token = None
        job.lease_expires_at = None
        job.completed_at = None
    db.commit()
    return _outcome_response(db, record)


def _memory_outcome_for_actor(
    db: Session, user: User, outcome_id: UUID, minimum_role: str,
    *, lock: bool = False,
) -> IncidentOutcome:
    statement = select(IncidentOutcome).where(
        IncidentOutcome.id == outcome_id,
        IncidentOutcome.organization_id == user.organization_id,
    )
    if lock:
        statement = statement.with_for_update()
    record = db.scalar(statement)
    if record is None:
        raise HTTPException(status_code=404, detail="Outcome not found")
    require_project_role(db, user, record.project_id, minimum_role)
    if is_simulation_project(db, user.organization_id, record.project_id):
        raise HTTPException(status_code=409, detail="Simulation outcomes cannot use production memory review")
    return record


def _memory_version_for_review(
    db: Session, record: IncidentOutcome, version_number: int,
) -> IncidentOutcomeVersion:
    version = db.scalar(select(IncidentOutcomeVersion).where(
        IncidentOutcomeVersion.outcome_id == record.id,
        IncidentOutcomeVersion.organization_id == record.organization_id,
        IncidentOutcomeVersion.project_id == record.project_id,
        IncidentOutcomeVersion.version == version_number,
    ))
    if version is None or version.review_status not in {"approved", "superseded"}:
        raise HTTPException(status_code=404, detail="Approved memory version not found")
    return version


@router.get("/outcomes/{outcome_id}/versions", response_model=list[MemoryVersionResponse], tags=["memory"])
def list_memory_versions(
    outcome_id: UUID, user: User = Depends(current_user), db: Session = Depends(get_db),
) -> list[MemoryVersionResponse]:
    record = _memory_outcome_for_actor(db, user, outcome_id, "viewer")
    versions = list(db.scalars(select(IncidentOutcomeVersion).where(
        IncidentOutcomeVersion.outcome_id == record.id,
        IncidentOutcomeVersion.organization_id == user.organization_id,
        IncidentOutcomeVersion.project_id == record.project_id,
    ).order_by(IncidentOutcomeVersion.version.desc())))
    return [_memory_version_response(db, record, version, user) for version in versions]


@router.post("/outcomes/{outcome_id}/critiques", response_model=MemoryCritiqueResponse,
             status_code=201, tags=["memory"])
def create_memory_critique(
    outcome_id: UUID, payload: MemoryCritiqueCreate,
    user: User = Depends(current_user), db: Session = Depends(get_db),
) -> MemoryCritique:
    record = _memory_outcome_for_actor(db, user, outcome_id, "engineer")
    version = _memory_version_for_review(db, record, payload.memory_version)
    from backend.services.memory_critic import assess_memory_version

    assessment = assess_memory_version(db, record, version)
    critique = MemoryCritique(
        organization_id=record.organization_id, project_id=record.project_id,
        outcome_id=record.id, memory_version=version.version,
        requesting_actor_id=user.id, deterministic_checks=assessment["deterministic_checks"],
        llm_summary=assessment["llm_summary"], llm_findings=assessment["llm_findings"],
        status=assessment["status"], model=assessment["model"],
        prompt_version=assessment["prompt_version"], schema_version=assessment["schema_version"],
        failure_code=assessment["failure_code"],
    )
    db.add(critique)
    db.commit()
    db.refresh(critique)
    return critique


@router.get("/outcomes/{outcome_id}/critiques", response_model=list[MemoryCritiqueResponse], tags=["memory"])
def list_memory_critiques(
    outcome_id: UUID, memory_version: int | None = Query(default=None, ge=1),
    user: User = Depends(current_user), db: Session = Depends(get_db),
) -> list[MemoryCritique]:
    record = _memory_outcome_for_actor(db, user, outcome_id, "viewer")
    statement = select(MemoryCritique).where(
        MemoryCritique.organization_id == user.organization_id,
        MemoryCritique.project_id == record.project_id,
        MemoryCritique.outcome_id == record.id,
    )
    if memory_version is not None:
        statement = statement.where(MemoryCritique.memory_version == memory_version)
    return list(db.scalars(statement.order_by(MemoryCritique.created_at.desc()).limit(100)))


@router.post("/outcomes/{outcome_id}/correction-proposals",
             response_model=MemoryCorrectionProposalResponse, status_code=201, tags=["memory"])
def submit_memory_correction(
    outcome_id: UUID, payload: MemoryCorrectionProposalCreate,
    user: User = Depends(current_user), db: Session = Depends(get_db),
) -> MemoryCorrectionProposalResponse:
    record = _memory_outcome_for_actor(db, user, outcome_id, "engineer", lock=True)
    if payload.base_version != record.current_approved_memory_version:
        raise HTTPException(status_code=409, detail="Correction base version is no longer current")
    base = _memory_version_for_review(db, record, payload.base_version)
    if base.review_status != "approved":
        raise HTTPException(status_code=409, detail="Correction base version is not current and approved")
    if payload.share_organization_wide is not None:
        require_project_role(db, user, record.project_id, "project_admin")
    if payload.critique_id is not None:
        critique = db.scalar(select(MemoryCritique).where(
            MemoryCritique.id == payload.critique_id,
            MemoryCritique.organization_id == record.organization_id,
            MemoryCritique.project_id == record.project_id,
            MemoryCritique.outcome_id == record.id,
            MemoryCritique.memory_version == base.version,
        ))
        if critique is None:
            raise HTTPException(status_code=404, detail="Critique not found for this outcome version")
    proposed = dict(base.snapshot) if isinstance(base.snapshot, dict) else {}
    for field in ("root_cause", "remediation", "outcome", "lessons"):
        value = getattr(payload, field)
        if value is not None:
            proposed[field] = value
    if payload.share_organization_wide is not None:
        proposed["memory_scope"] = "organization" if payload.share_organization_wide else "project"
    proposal = MemoryCorrectionProposal(
        organization_id=record.organization_id, project_id=record.project_id,
        outcome_id=record.id, base_version=base.version, proposed_snapshot=proposed,
        change_reason=payload.change_reason, critique_id=payload.critique_id,
        submitted_by=user.id, status="pending_review",
    )
    db.add(proposal)
    db.commit()
    db.refresh(proposal)
    return _proposal_response(db, proposal, user)


@router.get("/outcomes/{outcome_id}/correction-proposals",
            response_model=list[MemoryCorrectionProposalResponse], tags=["memory"])
def list_memory_correction_proposals(
    outcome_id: UUID, user: User = Depends(current_user), db: Session = Depends(get_db),
) -> list[MemoryCorrectionProposalResponse]:
    record = _memory_outcome_for_actor(db, user, outcome_id, "viewer")
    proposals = list(db.scalars(select(MemoryCorrectionProposal).where(
        MemoryCorrectionProposal.organization_id == user.organization_id,
        MemoryCorrectionProposal.project_id == record.project_id,
        MemoryCorrectionProposal.outcome_id == record.id,
    ).order_by(MemoryCorrectionProposal.submitted_at.desc()).limit(100)))
    return [_proposal_response(db, proposal, user) for proposal in proposals]


def _load_memory_proposal_for_admin(
    db: Session, user: User, proposal_id: UUID,
) -> tuple[IncidentOutcome, MemoryCorrectionProposal]:
    proposal_ref = db.scalar(select(MemoryCorrectionProposal).where(
        MemoryCorrectionProposal.id == proposal_id,
        MemoryCorrectionProposal.organization_id == user.organization_id,
    ))
    if proposal_ref is None:
        raise HTTPException(status_code=404, detail="Correction proposal not found")
    # Lock order is always outcome then proposal, serializing approvals per outcome.
    record = _memory_outcome_for_actor(db, user, proposal_ref.outcome_id, "project_admin", lock=True)
    proposal = db.scalar(select(MemoryCorrectionProposal).where(
        MemoryCorrectionProposal.id == proposal_id,
        MemoryCorrectionProposal.organization_id == user.organization_id,
        MemoryCorrectionProposal.project_id == record.project_id,
        MemoryCorrectionProposal.outcome_id == record.id,
    ).with_for_update())
    if proposal is None:
        raise HTTPException(status_code=404, detail="Correction proposal not found")
    return record, proposal


@router.post("/memory-correction-proposals/{proposal_id}/approve",
             response_model=MemoryCorrectionProposalResponse, tags=["memory"])
def approve_memory_correction(
    proposal_id: UUID, payload: MemoryCorrectionDecision,
    user: User = Depends(current_user), db: Session = Depends(get_db),
) -> MemoryCorrectionProposalResponse:
    record, proposal = _load_memory_proposal_for_admin(db, user, proposal_id)
    if proposal.status == "approved":
        return _proposal_response(db, proposal, user)
    if proposal.status != "pending_review":
        raise HTTPException(status_code=409, detail="Correction proposal is no longer pending review")
    if proposal.base_version != record.current_approved_memory_version:
        proposal.status = "stale"
        proposal.reviewed_by = user.id
        proposal.decided_at = datetime.now(timezone.utc)
        proposal.decision_reason = "Base version changed before approval; submit a new proposal."
        db.commit()
        raise HTTPException(status_code=409, detail="Correction proposal is stale and requires a new review")
    current = _memory_version_for_review(db, record, proposal.base_version)
    if current.review_status != "approved" or not isinstance(proposal.proposed_snapshot, dict):
        raise HTTPException(status_code=409, detail="Correction proposal requires reconciliation")
    protected = (
        "organization_id", "project_id", "incident_id", "component_id", "incident_title",
        "component_external_id", "environment", "region", "source_investigation_run_id",
        "evidence_references", "architecture_context", "confirmed_at", "trust_classification",
    )
    old_snapshot = current.snapshot if isinstance(current.snapshot, dict) else {}
    new_snapshot = dict(proposal.proposed_snapshot)
    if any(new_snapshot.get(key) != old_snapshot.get(key) for key in protected):
        raise HTTPException(status_code=409, detail="Correction proposal changes immutable provenance")
    if new_snapshot.get("memory_scope") not in {"project", "organization"}:
        raise HTTPException(status_code=409, detail="Correction proposal has invalid memory scope")
    if new_snapshot["memory_scope"] == "organization":
        require_project_role(db, user, record.project_id, "project_admin")
    incident = db.get(Incident, record.incident_id)
    component = db.get(Component, record.component_id)
    if incident is None or component is None:
        raise HTTPException(status_code=409, detail="Outcome scope requires reconciliation")
    next_version = db.scalar(select(func.max(IncidentOutcomeVersion.version)).where(
        IncidentOutcomeVersion.outcome_id == record.id,
    )) or 0
    next_version += 1
    new_version = IncidentOutcomeVersion(
        outcome_id=record.id, version=next_version, organization_id=record.organization_id,
        project_id=record.project_id, source_investigation_run_id=current.source_investigation_run_id,
        source_correction_proposal_id=proposal.id, snapshot=new_snapshot,
        review_status="approved", change_reason=proposal.change_reason, actor_user_id=user.id,
    )
    db.add(new_version)
    db.flush()
    status, error_code = _initial_retention_job_status(db, record, incident, component)
    db.add(MemoryRetentionJob(
        outcome_id=record.id, memory_version=next_version,
        organization_id=record.organization_id, project_id=record.project_id,
        status=status, attempt_count=0, last_error_code=error_code,
        available_at=datetime.now(timezone.utc),
    ))
    record.root_cause = new_snapshot["root_cause"]
    record.remediation = new_snapshot["remediation"]
    record.outcome = new_snapshot["outcome"]
    record.lessons = new_snapshot.get("lessons", "")
    record.memory_scope = new_snapshot["memory_scope"]
    record.current_approved_memory_version = next_version
    db.flush()
    current.review_status = "superseded"
    proposal.status = "approved"
    proposal.reviewed_by = user.id
    proposal.decided_at = datetime.now(timezone.utc)
    proposal.decision_reason = payload.reason
    proposal.resulting_version = next_version
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Correction approval conflicted with another update") from exc
    db.refresh(proposal)
    return _proposal_response(db, proposal, user)


@router.post("/memory-correction-proposals/{proposal_id}/reject",
             response_model=MemoryCorrectionProposalResponse, tags=["memory"])
def reject_memory_correction(
    proposal_id: UUID, payload: MemoryCorrectionDecision,
    user: User = Depends(current_user), db: Session = Depends(get_db),
) -> MemoryCorrectionProposalResponse:
    _record, proposal = _load_memory_proposal_for_admin(db, user, proposal_id)
    if proposal.status == "rejected":
        return _proposal_response(db, proposal, user)
    if proposal.status != "pending_review":
        raise HTTPException(status_code=409, detail="Correction proposal is no longer pending review")
    proposal.status = "rejected"
    proposal.reviewed_by = user.id
    proposal.decided_at = datetime.now(timezone.utc)
    proposal.decision_reason = payload.reason
    db.commit()
    return _proposal_response(db, proposal, user)


@router.post("/memory/recall", response_model=MemoryRecallResponse, tags=["memory"])
def recall_memory(payload: MemoryRecallRequest, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    from backend.services.experience_memory import recall_memory_context
    require_project_role(db, user, payload.project_id, "viewer")
    if is_simulation_project(db, user.organization_id, payload.project_id):
        return {"status": "simulation_isolated", "memories": []}
    memories, status = recall_memory_context(
        db, user.organization_id, payload.project_id, payload.query.strip(),
    )
    return {"status": status, "memories": memories}


@router.post("/components", response_model=ComponentResponse, status_code=201, tags=["components"])
def create_component(payload: ComponentCreate, user: User = Depends(current_user),
                     db: Session = Depends(get_db)) -> Component:
    require_project_role(db, user, payload.project_id, "engineer")
    project = db.scalar(select(Project).where(Project.id == payload.project_id,
                                               Project.organization_id == user.organization_id))
    if project is None:
        raise HTTPException(status_code=404, detail="Project not found")
    component = Component(organization_id=user.organization_id, **payload.model_dump())
    db.add(component)
    try:
        db.commit()
        db.refresh(component)
        return component
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail="Component identifier already exists in this project") from exc


@router.get("/components", response_model=list[ComponentResponse], tags=["components"])
def list_components(user: User = Depends(current_user), db: Session = Depends(get_db)) -> list[Component]:
    return list(db.scalars(select(Component).where(Component.organization_id == user.organization_id,
                                                    Component.project_id.in_(visible_project_ids(db, user)))
                           .order_by(Component.name)))


@router.post("/evidence", response_model=EvidenceResponse, status_code=201, tags=["evidence"])
def create_evidence(payload: EvidenceCreate, user: User = Depends(current_user),
                    db: Session = Depends(get_db)) -> EvidenceRecord:
    incident = db.scalar(select(Incident).where(
        Incident.id == payload.incident_id, Incident.organization_id == user.organization_id
    )) if payload.incident_id else None
    if payload.incident_id and incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    component = db.scalar(select(Component).where(
        Component.id == payload.component_id, Component.organization_id == user.organization_id
    )) if payload.component_id else None
    if payload.component_id and component is None:
        raise HTTPException(status_code=404, detail="Component not found")
    scoped_project_id = component.project_id if component else incident.project_id if incident else None
    if incident and component and incident.project_id != component.project_id:
        raise HTTPException(status_code=422, detail="Evidence incident and service must share a project")
    if scoped_project_id:
        require_project_role(db, user, scoped_project_id, "engineer")
    record = record_untrusted_evidence(
        db, organization_id=user.organization_id,
        component_id=payload.component_id, provider=payload.provider,
        source_ref=payload.source_ref, evidence_type=payload.evidence_type,
        payload=payload.payload, observed_at=payload.observed_at,
        authority=payload.authority, environment=payload.environment, region=payload.region,
        incident_id=payload.incident_id,
    )
    db.commit()
    db.refresh(record)
    return record


@router.get("/evidence", response_model=list[EvidenceResponse], tags=["evidence"])
def list_evidence(user: User = Depends(current_user), db: Session = Depends(get_db)) -> list[EvidenceRecord]:
    projects = visible_project_ids(db, user)
    return list(db.scalars(select(EvidenceRecord).where(
        EvidenceRecord.organization_id == user.organization_id,
        (EvidenceRecord.component_id.in_(select(Component.id).where(Component.project_id.in_(projects))) |
         EvidenceRecord.incident_id.in_(select(Incident.id).where(Incident.project_id.in_(projects)))),
    )
                           .order_by(EvidenceRecord.observed_at.desc()).limit(200)))


@router.post("/architecture/events", response_model=ArchitectureEventResponse,
             status_code=201, tags=["architecture"])
def create_architecture_event(payload: ArchitectureEventCreate,
                              user: User = Depends(current_user),
                              db: Session = Depends(get_db)) -> ArchitectureEvent:
    require_project_role(db, user, payload.project_id, "engineer")
    event = append_event(
        db, organization_id=user.organization_id, project_id=payload.project_id,
        component_id=payload.component_id,
        scope=ArchitectureScope(payload.environment, payload.region),
        event_kind=payload.event_kind, valid_from=payload.valid_from,
        evidence_id=payload.evidence_id, actor_user_id=user.id,
        attribute_path=payload.attribute_path, value=payload.value,
        related_component_id=payload.related_component_id,
        identity_value=payload.identity_value,
        supersedes_event_id=payload.supersedes_event_id, note=payload.note,
    )
    db.commit()
    db.refresh(event)
    return event


def _state_response(state) -> ArchitectureStateResponse:
    return ArchitectureStateResponse(
        component_id=state.component_id, environment=state.scope.environment,
        region=state.scope.region, valid_time=state.valid_time, known_at=state.known_at,
        attributes={key: item.value for key, item in state.attributes.items() if item.value is not REMOVED},
        dependencies=[component_id for component_id, item in state.dependencies.items() if item.value is True],
        identity=state.identity.value if state.identity else None,
        conflicts=state.conflicts, event_ids=state.event_ids,
    )


@router.get("/architecture/components/{component_id}/state",
            response_model=ArchitectureStateResponse, tags=["architecture"])
def architecture_state(
    component_id: UUID,
    environment: str = Query(min_length=1, max_length=100),
    region: str | None = Query(default=None, max_length=100),
    valid_time: datetime | None = None,
    known_at: datetime | None = None,
    user: User = Depends(current_user), db: Session = Depends(get_db),
) -> ArchitectureStateResponse:
    component = db.scalar(select(Component).where(
        Component.id == component_id, Component.organization_id == user.organization_id,
    ))
    if component is None:
        raise HTTPException(status_code=404, detail="Component not found")
    project_role(db, user, component.project_id)
    scope = ArchitectureScope(environment=environment, region=region)
    if any(value is not None and (value.tzinfo is None or value.utcoffset() is None)
           for value in (valid_time, known_at)):
        raise HTTPException(status_code=422, detail="Architecture query times must include a timezone")
    if valid_time is None and known_at is None:
        result = current_state(db, organization_id=user.organization_id,
                               component_id=component_id, scope=scope)
    else:
        now = db.scalar(select(func.clock_timestamp())) or datetime.now(timezone.utc)
        result = state_at(db, organization_id=user.organization_id,
                          component_id=component_id, scope=scope,
                          valid_time=valid_time or now, known_at=known_at or now)
    return _state_response(result)


@router.get("/architecture/components/{component_id}/events",
            response_model=list[ArchitectureEventResponse], tags=["architecture"])
def list_architecture_events(
    component_id: UUID, environment: str = Query(min_length=1, max_length=100),
    region: str | None = None, user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> list[ArchitectureEvent]:
    component = db.scalar(select(Component).where(
        Component.id == component_id, Component.organization_id == user.organization_id
    ))
    if component is None:
        raise HTTPException(status_code=404, detail="Component not found")
    project_role(db, user, component.project_id)
    query = select(ArchitectureEvent).where(
        ArchitectureEvent.organization_id == user.organization_id,
        ArchitectureEvent.component_id == component_id,
        ArchitectureEvent.environment == environment,
        ArchitectureEvent.region.is_(None) if region is None else ArchitectureEvent.region == region,
    ).order_by(ArchitectureEvent.valid_from, ArchitectureEvent.sequence_no)
    return list(db.scalars(query))


@router.post("/remediations", response_model=RemediationResponse,
             status_code=201, tags=["remediations"])
def create_remediation_api(payload: RemediationCreate,
                           user: User = Depends(current_user),
                           db: Session = Depends(get_db)) -> Remediation:
    require_project_role(db, user, payload.project_id, "engineer")
    remediation = create_remediation(
        db, organization_id=user.organization_id, project_id=payload.project_id,
        title=payload.title, strategy=payload.strategy,
        root_cause_confidence=payload.root_cause_confidence,
        historical_success_rate=payload.historical_success_rate,
    )
    db.commit()
    db.refresh(remediation)
    return remediation


@router.get("/remediations/search", response_model=list[RemediationResponse], tags=["remediations"])
def search_remediations(
    project_id: UUID,
    component_id: UUID,
    environment: str = Query(min_length=1, max_length=100),
    region: str | None = Query(default=None, max_length=100),
    q: str = Query(default="", max_length=300),
    limit: int = Query(default=20, ge=1, le=100),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> list[Remediation]:
    """Find historical strategies scoped to this tenant, project and service.

    Search only proposes historical candidates; callers must run deterministic
    verification before showing a strategy as applicable.
    """
    component = db.scalar(select(Component.id).where(
        Component.id == component_id,
        Component.project_id == project_id,
        Component.organization_id == user.organization_id,
    ))
    if component is None:
        raise HTTPException(status_code=404, detail="Component not found")
    project_role(db, user, project_id)

    query = select(Remediation).where(
        Remediation.organization_id == user.organization_id,
        Remediation.project_id == project_id,
        exists(select(OperationalAssumption.id).where(
            OperationalAssumption.organization_id == user.organization_id,
            OperationalAssumption.remediation_id == Remediation.id,
            OperationalAssumption.component_id == component_id,
            OperationalAssumption.environment == environment,
            OperationalAssumption.region.is_(None) if region is None
            else OperationalAssumption.region == region,
        )),
    )
    search_text = q.strip()
    if search_text:
        document = func.to_tsvector(
            literal_column("'english'::regconfig"),
            Remediation.title + literal_column("' '") + Remediation.strategy,
        )
        terms = func.websearch_to_tsquery("english", search_text)
        query = query.where(document.op("@@")(terms)).order_by(
            func.ts_rank(document, terms).desc(), Remediation.created_at.desc()
        )
    else:
        query = query.order_by(Remediation.created_at.desc())
    return list(db.scalars(query.limit(limit)))


def _attempt_response(db: Session, attempt: RemediationAttempt, user: User) -> RemediationAttemptResponse:
    reports = list(db.scalars(select(RemediationExecutionReport).where(
        RemediationExecutionReport.attempt_id == attempt.id,
        RemediationExecutionReport.organization_id == attempt.organization_id,
        RemediationExecutionReport.project_id == attempt.project_id,
    ).order_by(RemediationExecutionReport.report_number)))
    report_responses = []
    for report in reports:
        decision = db.scalar(select(RemediationExecutionDecision).where(
            RemediationExecutionDecision.report_id == report.id,
        ).order_by(RemediationExecutionDecision.decision_number.desc()).limit(1))
        history = list(db.scalars(select(RemediationExecutionDecision).where(
            RemediationExecutionDecision.report_id == report.id,
        ).order_by(RemediationExecutionDecision.decision_number)))
        report_responses.append(_execution_report_response(
            report, decision.decision if decision else "unreviewed",
            [RemediationExecutionDecisionResponse.model_validate(item) for item in history],
        ))
    latest = reports[-1] if reports else None
    latest_decision = None
    if latest is not None:
        latest_decision = db.scalar(select(RemediationExecutionDecision).where(
            RemediationExecutionDecision.report_id == latest.id,
        ).order_by(RemediationExecutionDecision.decision_number.desc()).limit(1))
    if latest is None:
        status = "not_reported"
    elif latest_decision is None:
        status = "attempt_reported"
    elif latest_decision.decision == "disputed":
        status = "execution_disputed"
    elif latest.execution_result == "failed":
        status = "execution_failed"
    elif latest.execution_result == "rolled_back":
        status = "execution_rolled_back"
    else:
        status = "execution_confirmed"
    role = project_role(db, user, attempt.project_id)
    can_review = role == "project_admin" and latest is not None and user.id != latest.reported_by \
        and user.id != latest.executor_user_id
    return RemediationAttemptResponse.model_validate({
        **attempt.__dict__, "status": status, "reports": report_responses, "can_review": can_review,
    })


def _execution_report_response(report: RemediationExecutionReport,
                               confirmation_status: str,
                               review_history: list[RemediationExecutionDecisionResponse] | None = None) -> RemediationExecutionReportResponse:
    return RemediationExecutionReportResponse.model_validate({
        **report.__dict__, "confirmation_status": confirmation_status,
        "review_history": review_history or [],
    })


def _scoped_attempt(db: Session, attempt_id: UUID, user: User, minimum_role: str = "viewer") -> RemediationAttempt:
    attempt = db.scalar(select(RemediationAttempt).where(
        RemediationAttempt.id == attempt_id,
        RemediationAttempt.organization_id == user.organization_id,
    ))
    if attempt is None:
        raise HTTPException(status_code=404, detail="Remediation attempt not found")
    require_project_role(db, user, attempt.project_id, minimum_role)
    if is_simulation_project(db, user.organization_id, attempt.project_id):
        raise HTTPException(status_code=404, detail="Remediation attempt not found")
    return attempt


def _validate_attempt_evidence(db: Session, attempt: RemediationAttempt, evidence_ids: list[UUID],
                               *, incident_id: UUID | None = None, allow_unlinked: bool = False) -> None:
    if not evidence_ids:
        return
    rows = list(db.scalars(select(EvidenceRecord).where(
        EvidenceRecord.id.in_(evidence_ids),
        EvidenceRecord.organization_id == attempt.organization_id,
        EvidenceRecord.component_id == attempt.component_id,
        EvidenceRecord.environment == attempt.environment,
        EvidenceRecord.region.is_(None) if attempt.region is None else EvidenceRecord.region == attempt.region,
        EvidenceRecord.incident_id.is_(None) if incident_id is None
        else EvidenceRecord.incident_id == incident_id
        if not allow_unlinked else (EvidenceRecord.incident_id.is_(None) | (EvidenceRecord.incident_id == incident_id)),
    )))
    if len({row.id for row in rows}) != len(set(evidence_ids)):
        raise HTTPException(status_code=400, detail="Evidence reference is outside the attempt scope")


@router.post("/remediations/{remediation_id}/attempts", response_model=RemediationAttemptResponse,
             status_code=201, tags=["remediations"])
def create_remediation_attempt(remediation_id: UUID, payload: RemediationAttemptCreate,
                               user: User = Depends(current_user), db: Session = Depends(get_db)) -> RemediationAttemptResponse:
    remediation = db.scalar(select(Remediation).where(
        Remediation.id == remediation_id, Remediation.organization_id == user.organization_id,
    ))
    if remediation is None:
        raise HTTPException(status_code=404, detail="Remediation not found")
    require_project_role(db, user, remediation.project_id, "engineer")
    if is_simulation_project(db, user.organization_id, remediation.project_id):
        raise HTTPException(status_code=403, detail="Simulation projects cannot record production remediation attempts")
    incident = db.scalar(select(Incident).where(
        Incident.id == payload.incident_id, Incident.organization_id == user.organization_id,
        Incident.project_id == remediation.project_id,
    ))
    component = db.scalar(select(Component).where(
        Component.id == payload.component_id, Component.organization_id == user.organization_id,
        Component.project_id == remediation.project_id,
    ))
    if incident is None or component is None:
        raise HTTPException(status_code=404, detail="Incident or component not found in this project")
    if (payload.environment != component.environment or payload.region != component.region
            or payload.plan.baseline_end > datetime.now(timezone.utc)):
        raise HTTPException(status_code=400, detail="Plan scope or baseline interval is invalid")
    run = None
    if payload.investigation_run_id is not None:
        run = db.scalar(select(InvestigationRun).where(
            InvestigationRun.id == payload.investigation_run_id,
            InvestigationRun.organization_id == user.organization_id,
            InvestigationRun.project_id == remediation.project_id,
            InvestigationRun.incident_id == incident.id,
            InvestigationRun.component_id == component.id,
        ))
        if run is None:
            raise HTTPException(status_code=400, detail="Investigation run is outside the attempt scope")
    if payload.outcome_id is not None:
        outcome = db.scalar(select(IncidentOutcome).where(
            IncidentOutcome.id == payload.outcome_id,
            IncidentOutcome.organization_id == user.organization_id,
            IncidentOutcome.project_id == remediation.project_id,
            IncidentOutcome.incident_id == incident.id,
            IncidentOutcome.component_id == component.id,
        ))
        if outcome is None:
            raise HTTPException(status_code=400, detail="Outcome is outside the attempt scope")
    plan = payload.plan.model_dump(mode="json")
    plan["scope"] = {"organization_id": str(user.organization_id), "project_id": str(remediation.project_id),
                     "component_id": str(component.id), "environment": component.environment,
                     "region": component.region}
    plan["trust_requirements"] = {"evidence_classification": "trusted_production_provider_only",
                                  "complete_incident_alert_coverage_required": True}
    attempt = RemediationAttempt(
        organization_id=user.organization_id, project_id=remediation.project_id,
        remediation_id=remediation.id, incident_id=incident.id, component_id=component.id,
        investigation_run_id=run.id if run else None,
        outcome_id=payload.outcome_id, environment=component.environment, region=component.region,
        plan_snapshot=plan, plan_created_by=user.id,
    )
    db.add(attempt)
    db.commit()
    db.refresh(attempt)
    return _attempt_response(db, attempt, user)


@router.get("/incidents/{incident_id}/remediation-attempts", response_model=list[RemediationAttemptResponse], tags=["incidents"])
def list_incident_remediation_attempts(incident_id: UUID, user: User = Depends(current_user),
                                       db: Session = Depends(get_db)) -> list[RemediationAttemptResponse]:
    incident = db.scalar(select(Incident).where(
        Incident.id == incident_id, Incident.organization_id == user.organization_id,
    ))
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    require_project_role(db, user, incident.project_id, "viewer")
    if is_simulation_project(db, user.organization_id, incident.project_id):
        return []
    attempts = db.scalars(select(RemediationAttempt).where(
        RemediationAttempt.incident_id == incident.id,
        RemediationAttempt.organization_id == user.organization_id,
        RemediationAttempt.project_id == incident.project_id,
    ).order_by(RemediationAttempt.created_at.desc()))
    return [_attempt_response(db, item, user) for item in attempts]


@router.get("/remediations/{remediation_id}/attempts", response_model=list[RemediationAttemptResponse], tags=["remediations"])
def list_remediation_attempts(remediation_id: UUID, user: User = Depends(current_user),
                              db: Session = Depends(get_db)) -> list[RemediationAttemptResponse]:
    remediation = db.scalar(select(Remediation).where(
        Remediation.id == remediation_id, Remediation.organization_id == user.organization_id,
    ))
    if remediation is None:
        raise HTTPException(status_code=404, detail="Remediation not found")
    require_project_role(db, user, remediation.project_id, "viewer")
    if is_simulation_project(db, user.organization_id, remediation.project_id):
        return []
    attempts = db.scalars(select(RemediationAttempt).where(
        RemediationAttempt.remediation_id == remediation.id,
        RemediationAttempt.organization_id == user.organization_id,
        RemediationAttempt.project_id == remediation.project_id,
    ).order_by(RemediationAttempt.created_at.desc()))
    return [_attempt_response(db, item, user) for item in attempts]


@router.post("/remediation-attempts/{attempt_id}/execution-reports",
             response_model=RemediationExecutionReportResponse, status_code=201, tags=["remediations"])
def report_remediation_execution(attempt_id: UUID, payload: RemediationExecutionReportCreate,
                                 user: User = Depends(current_user), db: Session = Depends(get_db)) -> RemediationExecutionReportResponse:
    attempt = _scoped_attempt(db, attempt_id, user, "engineer")
    db.scalar(select(RemediationAttempt).where(RemediationAttempt.id == attempt.id).with_for_update())
    if payload.executed_at <= attempt.created_at or payload.executed_at > datetime.now(timezone.utc):
        raise HTTPException(status_code=400, detail="Execution must occur after its predeclared plan and not in the future")
    if payload.executor_user_id is not None and db.scalar(select(User.id).where(
        User.id == payload.executor_user_id, User.organization_id == user.organization_id,
    )) is None:
        raise HTTPException(status_code=400, detail="Executor is outside the organization")
    _validate_attempt_evidence(db, attempt, payload.evidence_ids, incident_id=attempt.incident_id,
                               allow_unlinked=True)
    number = (db.scalar(select(func.max(RemediationExecutionReport.report_number)).where(
        RemediationExecutionReport.attempt_id == attempt.id,
    )) or 0) + 1
    report = RemediationExecutionReport(
        attempt_id=attempt.id, organization_id=attempt.organization_id, project_id=attempt.project_id,
        report_number=number, executor_label=payload.executor_label,
        executor_user_id=payload.executor_user_id, reported_by=user.id, executed_at=payload.executed_at,
        execution_result=payload.execution_result, details=payload.details,
        evidence_ids=[str(value) for value in payload.evidence_ids],
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    return _execution_report_response(report, "unreviewed")


@router.post("/remediation-attempts/{attempt_id}/confirmations",
             response_model=RemediationExecutionReportResponse, tags=["remediations"])
def review_remediation_execution(attempt_id: UUID, payload: RemediationExecutionDecisionCreate,
                                 user: User = Depends(current_user), db: Session = Depends(get_db)) -> RemediationExecutionReportResponse:
    attempt = _scoped_attempt(db, attempt_id, user, "project_admin")
    db.scalar(select(RemediationAttempt).where(RemediationAttempt.id == attempt.id).with_for_update())
    report = db.scalar(select(RemediationExecutionReport).where(
        RemediationExecutionReport.attempt_id == attempt.id,
        RemediationExecutionReport.organization_id == attempt.organization_id,
        RemediationExecutionReport.project_id == attempt.project_id,
    ).order_by(RemediationExecutionReport.report_number.desc()).limit(1).with_for_update())
    if report is None:
        raise HTTPException(status_code=409, detail="No execution report is available to review")
    if user.id in {report.reported_by, report.executor_user_id}:
        raise HTTPException(status_code=403, detail="Execution must be reviewed by a separate project administrator")
    _validate_attempt_evidence(db, attempt, payload.evidence_ids, incident_id=attempt.incident_id,
                               allow_unlinked=True)
    number = (db.scalar(select(func.max(RemediationExecutionDecision.decision_number)).where(
        RemediationExecutionDecision.report_id == report.id,
    )) or 0) + 1
    decision = RemediationExecutionDecision(
        report_id=report.id, attempt_id=attempt.id, organization_id=attempt.organization_id,
        project_id=attempt.project_id, decision_number=number, decision=payload.decision,
        reviewer_id=user.id, reason=payload.reason,
        evidence_ids=[str(value) for value in payload.evidence_ids],
    )
    db.add(decision)
    db.commit()
    db.refresh(decision)
    history = list(db.scalars(select(RemediationExecutionDecision).where(
        RemediationExecutionDecision.report_id == report.id,
    ).order_by(RemediationExecutionDecision.decision_number)))
    return _execution_report_response(report, decision.decision,
        [RemediationExecutionDecisionResponse.model_validate(item) for item in history])


@router.post("/remediation-attempts/{attempt_id}/effectiveness-reviews",
             response_model=EffectivenessReviewResponse, status_code=201, tags=["remediations"])
def evaluate_remediation_effectiveness(attempt_id: UUID, user: User = Depends(current_user),
                                       db: Session = Depends(get_db)) -> RemediationEffectivenessReview:
    attempt = _scoped_attempt(db, attempt_id, user, "engineer")
    db.scalar(select(RemediationAttempt).where(RemediationAttempt.id == attempt.id).with_for_update())
    report, confirmed, _ = latest_report_and_decision(db, attempt)
    if report is None:
        raise HTTPException(status_code=409, detail="Execution must be reported before effectiveness evaluation")
    now = datetime.now(timezone.utc)
    baseline, post, coverage, evidence_ids, confounders, recurrence_confirmed = collect_evaluation(
        db, attempt, report, evaluated_at=now,
    )
    outcome = evaluate_effectiveness(
        plan=attempt.plan_snapshot, plan_created_at=attempt.created_at,
        report={"executed_at": report.executed_at, "execution_result": report.execution_result},
        execution_confirmed=confirmed, baseline=baseline, post=post, coverage=coverage,
        recurrence_confirmed=recurrence_confirmed, confounders=confounders, evaluated_at=now,
    )
    latest_number = db.scalar(select(func.max(RemediationEffectivenessReview.evaluation_number)).where(
        RemediationEffectivenessReview.attempt_id == attempt.id,
    )) or 0
    review = RemediationEffectivenessReview(
        attempt_id=attempt.id, report_id=report.id, organization_id=attempt.organization_id,
        project_id=attempt.project_id, evaluation_number=latest_number + 1, status=outcome["status"],
        plan_snapshot=attempt.plan_snapshot,
        observation_window={"executed_at": report.executed_at.isoformat(),
                            "observation_window_seconds": attempt.plan_snapshot["observation_window_seconds"],
                            "planned_end": (report.executed_at + timedelta(
                                seconds=attempt.plan_snapshot["observation_window_seconds"])).isoformat()},
        baseline_measurements=baseline, post_measurements=post, coverage=coverage,
        evidence_ids=[str(item) for item in evidence_ids], reasons=outcome["reasons"],
        evaluated_by=user.id, evaluated_at=now,
    )
    if outcome["status"] == "recurred":
        rels = list(db.scalars(select(IncidentRelationship.id).join(
            IncidentRelationshipDecision, IncidentRelationshipDecision.relationship_id == IncidentRelationship.id,
        ).where(
            IncidentRelationship.attempt_id == attempt.id,
            IncidentRelationship.execution_report_id == report.id,
            IncidentRelationshipDecision.decision.in_({"confirmed_exact_recurrence", "confirmed_related_recurrence"}),
        )))
        review.recurrence_relationship_ids = [str(value) for value in rels]
    db.add(review)
    db.commit()
    db.refresh(review)
    return review


@router.get("/remediation-attempts/{attempt_id}/effectiveness-reviews",
            response_model=list[EffectivenessReviewResponse], tags=["remediations"])
def list_effectiveness_reviews(attempt_id: UUID, user: User = Depends(current_user),
                               db: Session = Depends(get_db)) -> list[RemediationEffectivenessReview]:
    attempt = _scoped_attempt(db, attempt_id, user, "viewer")
    return list(db.scalars(select(RemediationEffectivenessReview).where(
        RemediationEffectivenessReview.attempt_id == attempt.id,
        RemediationEffectivenessReview.organization_id == user.organization_id,
        RemediationEffectivenessReview.project_id == attempt.project_id,
    ).order_by(RemediationEffectivenessReview.evaluation_number)))


@router.post("/incidents/{incident_id}/relationships", response_model=IncidentRelationshipResponse,
             status_code=201, tags=["incidents"])
def propose_incident_relationship(incident_id: UUID, payload: IncidentRelationshipCreate,
                                  user: User = Depends(current_user), db: Session = Depends(get_db)) -> IncidentRelationshipResponse:
    origin = db.scalar(select(Incident).where(
        Incident.id == incident_id, Incident.organization_id == user.organization_id,
    ))
    if origin is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    require_project_role(db, user, origin.project_id, "engineer")
    attempt = _scoped_attempt(db, payload.attempt_id, user, "engineer")
    later = db.scalar(select(Incident).where(
        Incident.id == payload.later_incident_id,
        Incident.organization_id == user.organization_id,
        Incident.project_id == origin.project_id,
    ))
    if later is None or attempt.incident_id != origin.id:
        raise HTTPException(status_code=404, detail="Relationship records are outside the origin project or attempt")
    latest_report = db.scalar(select(RemediationExecutionReport).where(
        RemediationExecutionReport.attempt_id == attempt.id,
    ).order_by(RemediationExecutionReport.report_number.desc()).limit(1))
    if latest_report is None or later.occurred_at <= latest_report.executed_at:
        raise HTTPException(status_code=400, detail="A candidate recurrence must occur after a reported execution")
    _validate_attempt_evidence(db, attempt, payload.evidence_ids, incident_id=later.id)
    if not payload.evidence_ids:
        raise HTTPException(status_code=400, detail="A candidate must cite same-component evidence from the later incident")
    origin_fingerprints = set(db.scalars(select(Alert.fingerprint).where(
        Alert.organization_id == user.organization_id, Alert.project_id == origin.project_id,
        Alert.incident_id == origin.id, Alert.component_id == attempt.component_id,
    )))
    later_fingerprints = set(db.scalars(select(Alert.fingerprint).where(
        Alert.organization_id == user.organization_id, Alert.project_id == origin.project_id,
        Alert.incident_id == later.id, Alert.component_id == attempt.component_id,
    )))
    matching = {"same_project": True, "same_component": True,
                "same_environment": True, "same_region": True,
                "shared_alert_fingerprints": sorted(origin_fingerprints & later_fingerprints),
                "candidate_only": True}
    relationship = IncidentRelationship(
        organization_id=user.organization_id, project_id=origin.project_id,
        origin_incident_id=origin.id, later_incident_id=later.id, attempt_id=attempt.id,
        execution_report_id=latest_report.id,
        component_id=attempt.component_id, environment=attempt.environment, region=attempt.region,
        proposed_type=payload.proposed_type, reason=payload.reason, matching_characteristics=matching,
        evidence_ids=[str(value) for value in payload.evidence_ids], proposed_by=user.id,
    )
    db.add(relationship)
    db.commit()
    db.refresh(relationship)
    return IncidentRelationshipResponse.model_validate({**relationship.__dict__, "status": "candidate"})


@router.get("/incidents/{incident_id}/relationships", response_model=list[IncidentRelationshipResponse], tags=["incidents"])
def list_incident_relationships(incident_id: UUID, user: User = Depends(current_user),
                                db: Session = Depends(get_db)) -> list[IncidentRelationshipResponse]:
    incident = db.scalar(select(Incident).where(
        Incident.id == incident_id, Incident.organization_id == user.organization_id,
    ))
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    require_project_role(db, user, incident.project_id, "viewer")
    relationships = list(db.scalars(select(IncidentRelationship).where(
        IncidentRelationship.organization_id == user.organization_id,
        IncidentRelationship.project_id == incident.project_id,
        (IncidentRelationship.origin_incident_id == incident.id)
        | (IncidentRelationship.later_incident_id == incident.id),
    ).order_by(IncidentRelationship.created_at)))
    results = []
    for relationship in relationships:
        decision = db.scalar(select(IncidentRelationshipDecision).where(
            IncidentRelationshipDecision.relationship_id == relationship.id,
        ).order_by(IncidentRelationshipDecision.decision_number.desc()).limit(1))
        history = list(db.scalars(select(IncidentRelationshipDecision).where(
            IncidentRelationshipDecision.relationship_id == relationship.id,
        ).order_by(IncidentRelationshipDecision.decision_number)))
        results.append(IncidentRelationshipResponse.model_validate({**relationship.__dict__,
            "status": decision.decision if decision else "candidate",
            "reviewer_id": decision.reviewer_id if decision else None,
            "review_reason": decision.reason if decision else None,
            "decision_history": [IncidentRelationshipDecisionResponse.model_validate(item) for item in history],
            "can_review": project_role(db, user, incident.project_id) == "project_admin"
                          and user.id != relationship.proposed_by,
        }))
    return results


@router.post("/incident-relationships/{relationship_id}/decisions",
             response_model=IncidentRelationshipResponse, tags=["incidents"])
def decide_incident_relationship(relationship_id: UUID, payload: IncidentRelationshipDecisionCreate,
                                 user: User = Depends(current_user), db: Session = Depends(get_db)) -> IncidentRelationshipResponse:
    relationship = db.scalar(select(IncidentRelationship).where(
        IncidentRelationship.id == relationship_id, IncidentRelationship.organization_id == user.organization_id,
    ))
    if relationship is None:
        raise HTTPException(status_code=404, detail="Incident relationship not found")
    require_project_role(db, user, relationship.project_id, "project_admin")
    db.scalar(select(IncidentRelationship).where(IncidentRelationship.id == relationship.id).with_for_update())
    if user.id == relationship.proposed_by:
        raise HTTPException(status_code=403, detail="A different project administrator must review this relationship")
    attempt = _scoped_attempt(db, relationship.attempt_id, user, "project_admin")
    report = db.scalar(select(RemediationExecutionReport).where(
        RemediationExecutionReport.id == relationship.execution_report_id,
        RemediationExecutionReport.attempt_id == attempt.id,
        RemediationExecutionReport.organization_id == attempt.organization_id,
        RemediationExecutionReport.project_id == attempt.project_id,
    ))
    decision = db.scalar(select(RemediationExecutionDecision).where(
        RemediationExecutionDecision.report_id == relationship.execution_report_id,
    ).order_by(RemediationExecutionDecision.decision_number.desc()).limit(1))
    confirmed = decision is not None and decision.decision == "confirmed"
    later = db.get(Incident, relationship.later_incident_id)
    if later is None:
        raise HTTPException(status_code=409, detail="Later incident is unavailable")
    if payload.decision != "rejected" and (
        report is None or not confirmed or later.occurred_at <= report.executed_at
    ):
        raise HTTPException(status_code=409, detail="Recurrence requires a confirmed execution and a later incident")
    _validate_attempt_evidence(db, attempt, payload.evidence_ids, incident_id=later.id)
    if payload.decision != "rejected" and not payload.evidence_ids:
        raise HTTPException(status_code=400, detail="A confirmed recurrence requires supporting evidence references")
    if payload.decision != "rejected":
        rows = list(db.scalars(select(EvidenceRecord).where(EvidenceRecord.id.in_(payload.evidence_ids))))
        if not all(is_trusted_provider_evidence(row, known_at=datetime.now(timezone.utc)) for row in rows):
            raise HTTPException(status_code=400, detail="Recurrence support must be trusted provider evidence")
    number = (db.scalar(select(func.max(IncidentRelationshipDecision.decision_number)).where(
        IncidentRelationshipDecision.relationship_id == relationship.id,
    )) or 0) + 1
    decision = IncidentRelationshipDecision(
        relationship_id=relationship.id, organization_id=relationship.organization_id,
        project_id=relationship.project_id, decision_number=number, decision=payload.decision,
        reviewer_id=user.id, reason=payload.reason, evidence_ids=[str(value) for value in payload.evidence_ids],
    )
    db.add(decision)
    db.commit()
    db.refresh(decision)
    history = list(db.scalars(select(IncidentRelationshipDecision).where(
        IncidentRelationshipDecision.relationship_id == relationship.id,
    ).order_by(IncidentRelationshipDecision.decision_number)))
    return IncidentRelationshipResponse.model_validate({**relationship.__dict__,
        "status": decision.decision, "reviewer_id": user.id, "review_reason": payload.reason,
        "decision_history": [IncidentRelationshipDecisionResponse.model_validate(item) for item in history],
        "can_review": False,
    })


@router.post("/remediations/{remediation_id}/preconditions",
             response_model=AssumptionResponse, status_code=201, tags=["remediations"])
def create_precondition(remediation_id: UUID, payload: AssumptionCreate,
                         user: User = Depends(current_user),
                         db: Session = Depends(get_db)) -> AssumptionResponse:
    remediation = db.scalar(select(Remediation).where(
        Remediation.id == remediation_id,
        Remediation.organization_id == user.organization_id,
    ))
    if remediation is None:
        raise HTTPException(status_code=404, detail="Remediation not found")
    require_project_role(db, user, remediation.project_id, "engineer")
    assumption = create_assumption(
        db, organization_id=user.organization_id, actor=user,
        remediation_id=remediation_id, **payload.model_dump(),
    )
    db.commit()
    db.refresh(assumption)
    return _assumption_response(db, assumption)


@router.get("/remediations/{remediation_id}/preconditions",
            response_model=list[AssumptionResponse], tags=["remediations"])
def list_preconditions(remediation_id: UUID, component_id: UUID,
                       user: User = Depends(current_user),
                       db: Session = Depends(get_db)) -> list[AssumptionResponse]:
    remediation = db.scalar(select(Remediation).where(
        Remediation.id == remediation_id, Remediation.organization_id == user.organization_id
    ))
    if remediation is None:
        raise HTTPException(status_code=404, detail="Remediation not found")
    require_project_role(db, user, remediation.project_id, "viewer")
    component = db.scalar(select(Component.id).where(
        Component.id == component_id,
        Component.organization_id == user.organization_id,
        Component.project_id == remediation.project_id,
    ))
    if component is None:
        raise HTTPException(status_code=404, detail="Component not found")
    assumptions = list(db.scalars(select(OperationalAssumption).where(
        OperationalAssumption.organization_id == user.organization_id,
        OperationalAssumption.remediation_id == remediation_id,
        OperationalAssumption.component_id == component_id,
    ).order_by(OperationalAssumption.created_at, OperationalAssumption.id)))
    return [_assumption_response(db, assumption) for assumption in assumptions]


@router.post("/assumptions/{assumption_id}/lifecycle",
             response_model=AssumptionResponse, tags=["assumptions"])
def transition_precondition(assumption_id: UUID, payload: AssumptionTransitionRequest,
                            user: User = Depends(current_user),
                            db: Session = Depends(get_db)) -> AssumptionResponse:
    project_id = db.scalar(select(OperationalAssumption.project_id).where(
        OperationalAssumption.id == assumption_id,
        OperationalAssumption.organization_id == user.organization_id,
    ))
    if project_id is None:
        raise HTTPException(status_code=404, detail="Assumption not found")
    minimum_role = "project_admin" if payload.to_status in {"accepted", "rejected"} else "engineer"
    require_project_role(db, user, project_id, minimum_role)
    assumption = transition_assumption(
        db, organization_id=user.organization_id, assumption_id=assumption_id,
        actor=user, to_status=payload.to_status, reason=payload.reason,
    )
    db.commit()
    db.refresh(assumption)
    return _assumption_response(db, assumption)


@router.get("/assumptions/{assumption_id}/lifecycle",
            response_model=list[AssumptionLifecycleResponse], tags=["assumptions"])
def assumption_lifecycle(assumption_id: UUID, user: User = Depends(current_user),
                         db: Session = Depends(get_db)) -> list[AssumptionLifecycleEvent]:
    assumption = db.scalar(select(OperationalAssumption).where(
        OperationalAssumption.id == assumption_id,
        OperationalAssumption.organization_id == user.organization_id,
    ))
    if assumption is None:
        raise HTTPException(status_code=404, detail="Assumption not found")
    require_project_role(db, user, assumption.project_id, "viewer")
    return list(db.scalars(select(AssumptionLifecycleEvent).where(
        AssumptionLifecycleEvent.assumption_id == assumption_id,
        AssumptionLifecycleEvent.organization_id == user.organization_id,
    ).order_by(AssumptionLifecycleEvent.recorded_at, AssumptionLifecycleEvent.id)))


@router.post("/verification", response_model=VerificationResponse,
             status_code=201, tags=["verification"])
def verify_api(payload: VerificationRequest, user: User = Depends(current_user),
               db: Session = Depends(get_db)) -> VerificationResult:
    component = db.scalar(select(Component).where(
        Component.id == payload.component_id, Component.organization_id == user.organization_id,
    ))
    if component is None:
        raise HTTPException(status_code=404, detail="Component not found")
    require_project_role(db, user, component.project_id, "engineer")
    result = verify_remediation(
        db, organization_id=user.organization_id, actor=user,
        remediation_id=payload.remediation_id, component_id=payload.component_id,
        environment=payload.environment, region=payload.region,
        incident_id=payload.incident_id, valid_time=payload.valid_time,
        known_at=payload.known_at,
    )
    db.commit()
    db.refresh(result)
    return result


@router.get("/verification/{verification_id}", response_model=VerificationResponse,
            tags=["verification"])
def get_verification(verification_id: UUID, user: User = Depends(current_user),
                     db: Session = Depends(get_db)) -> VerificationResult:
    result = db.scalar(select(VerificationResult).where(
        VerificationResult.id == verification_id,
        VerificationResult.organization_id == user.organization_id,
    ))
    if result is None:
        raise HTTPException(status_code=404, detail="Verification result not found")
    project_id = db.scalar(select(Remediation.project_id).where(
        Remediation.id == result.remediation_id,
        Remediation.organization_id == user.organization_id,
    ))
    if project_id is None:
        raise HTTPException(status_code=404, detail="Verification result not found")
    component = db.scalar(select(Component).where(
        Component.id == result.component_id,
        Component.organization_id == user.organization_id,
    ))
    incident = db.scalar(select(Incident).where(
        Incident.id == result.incident_id,
        Incident.organization_id == user.organization_id,
    )) if result.incident_id else None
    if (component is None or component.project_id != project_id
            or (result.incident_id and (incident is None or incident.project_id != project_id))):
        raise HTTPException(status_code=404, detail="Verification result not found")
    require_project_role(db, user, project_id, "viewer")
    return result


@router.post("/incidents/{incident_id}/investigations", response_model=InvestigationResponse,
             status_code=201, tags=["investigations"])
def investigate_incident(incident_id: UUID, payload: InvestigationCreate,
                         user: User = Depends(current_user),
                         db: Session = Depends(get_db)) -> InvestigationRun:
    incident = db.scalar(select(Incident).where(
        Incident.id == incident_id, Incident.organization_id == user.organization_id,
    ))
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    require_project_role(db, user, incident.project_id, "engineer")
    if is_simulation_project(db, user.organization_id, incident.project_id):
        raise HTTPException(status_code=409, detail="Use the simulation investigation endpoint for this project")
    component = db.scalar(select(Component.id).where(
        Component.id == payload.component_id,
        Component.organization_id == user.organization_id,
        Component.project_id == incident.project_id,
    ))
    if component is None:
        raise HTTPException(status_code=404, detail="Component not found")
    try:
        report = run_investigation(
            db=db, organization_id=user.organization_id, actor=user,
            incident_id=incident_id, component_id=payload.component_id,
            environment=payload.environment, region=payload.region, query=payload.query,
        )
        run = InvestigationRun(
            organization_id=user.organization_id, project_id=incident.project_id,
            incident_id=incident_id, component_id=payload.component_id,
            actor_user_id=user.id, status="completed", report=report,
        )
        db.add(run)
        db.commit()
        db.refresh(run)
        return run
    except HTTPException:
        db.rollback()
        raise
    except Exception as exc:
        db.rollback()
        logger.exception("Incident investigation failed", extra={
            "organization_id": str(user.organization_id), "incident_id": str(incident_id),
            "component_id": str(payload.component_id),
        })
        raise HTTPException(status_code=503, detail="Investigation could not be completed") from exc


@router.get("/simulations/scenarios", response_model=list[SimulationScenarioResponse],
            tags=["investigations"])
def list_simulation_scenarios(user: User = Depends(current_user),
                              db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    return available_simulations(db, user)


@router.post("/simulations/investigations", response_model=InvestigationResponse,
             status_code=201, tags=["investigations"])
def investigate_simulation(payload: SimulationInvestigationCreate,
                           user: User = Depends(current_user),
                           db: Session = Depends(get_db)) -> InvestigationRun:
    simulation = resolve_simulation(db, user, payload.scenario_key)
    if simulation is None:
        raise HTTPException(status_code=404, detail="Simulation scenario not found or unavailable")
    try:
        report = run_investigation(
            db=db, organization_id=user.organization_id, actor=user,
            incident_id=simulation.incident_id, component_id=simulation.component_id,
            environment=db.get(Component, simulation.component_id).environment,
            region=db.get(Component, simulation.component_id).region,
            query="", simulation_context=simulation,
        )
        run = InvestigationRun(
            organization_id=user.organization_id, project_id=simulation.project_id,
            incident_id=simulation.incident_id, component_id=simulation.component_id,
            actor_user_id=user.id, status="completed", report=report,
        )
        db.add(run)
        db.commit()
        db.refresh(run)
        return run
    except HTTPException:
        db.rollback()
        raise
    except Exception as exc:
        db.rollback()
        logger.exception("Simulation investigation failed", extra={
            "organization_id": str(user.organization_id),
            "scenario_key": payload.scenario_key,
        })
        raise HTTPException(status_code=503, detail="Simulation investigation could not be completed") from exc


@router.post("/incidents/{incident_id}/investigation-jobs", response_model=InvestigationJobResponse,
             status_code=202, tags=["investigations"])
def enqueue_investigation(incident_id: UUID, payload: InvestigationCreate,
                          user: User = Depends(current_user),
                          db: Session = Depends(get_db)) -> InvestigationJob:
    incident = db.scalar(select(Incident).where(
        Incident.id == incident_id, Incident.organization_id == user.organization_id,
    ))
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    require_project_role(db, user, incident.project_id, "engineer")
    if is_simulation_project(db, user.organization_id, incident.project_id):
        raise HTTPException(status_code=409, detail="Use the simulation investigation endpoint for this project")
    component = db.scalar(select(Component.id).where(
        Component.id == payload.component_id, Component.organization_id == user.organization_id,
        Component.project_id == incident.project_id,
    ))
    if component is None:
        raise HTTPException(status_code=404, detail="Component not found")
    job = InvestigationJob(
        organization_id=user.organization_id, project_id=incident.project_id,
        incident_id=incident_id, component_id=payload.component_id, actor_user_id=user.id,
        request=payload.model_dump(mode="json"), status="queued", attempts=0,
    )
    db.add(job)
    db.commit()
    db.refresh(job)
    return job


@router.get("/investigation-jobs/{job_id}", response_model=InvestigationJobResponse,
            tags=["investigations"])
def get_investigation_job(job_id: UUID, user: User = Depends(current_user),
                          db: Session = Depends(get_db)) -> InvestigationJob:
    job = db.scalar(select(InvestigationJob).where(
        InvestigationJob.id == job_id, InvestigationJob.organization_id == user.organization_id,
    ))
    if job is None:
        raise HTTPException(status_code=404, detail="Investigation job not found")
    project_role(db, user, job.project_id)
    return job


@router.get("/incidents/{incident_id}/investigations", response_model=list[InvestigationResponse],
            tags=["investigations"])
def list_investigations(incident_id: UUID, user: User = Depends(current_user),
                        db: Session = Depends(get_db)) -> list[InvestigationRun]:
    if db.scalar(select(Incident.id).where(
        Incident.id == incident_id, Incident.organization_id == user.organization_id,
    )) is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    incident = db.get(Incident, incident_id)
    project_role(db, user, incident.project_id)
    return list(db.scalars(select(InvestigationRun).where(
        InvestigationRun.organization_id == user.organization_id,
        InvestigationRun.incident_id == incident_id,
    ).order_by(InvestigationRun.created_at.desc()).limit(50)))


@router.get("/investigations/{investigation_id}", response_model=InvestigationResponse,
            tags=["investigations"])
def get_investigation(investigation_id: UUID, user: User = Depends(current_user),
                      db: Session = Depends(get_db)) -> InvestigationRun:
    run = db.scalar(select(InvestigationRun).where(
        InvestigationRun.id == investigation_id,
        InvestigationRun.organization_id == user.organization_id,
    ))
    if run is None:
        raise HTTPException(status_code=404, detail="Investigation not found")
    project_role(db, user, run.project_id)
    return run


@router.get("/telemetry/components/{component_id}", tags=["telemetry"])
def component_telemetry(
    component_id: UUID,
    start: datetime | None = None,
    end: datetime | None = None,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> dict:
    component = db.scalar(select(Component).where(
        Component.id == component_id, Component.organization_id == user.organization_id,
    ))
    if component is None:
        raise HTTPException(status_code=404, detail="Component not found")
    project_role(db, user, component.project_id)
    try:
        return query_component_telemetry(
            organization_id=user.organization_id, component=component, start=start, end=end, db=db,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/projects/{project_id}/telemetry/services", tags=["telemetry"])
def telemetry_services(
    project_id: UUID,
    start: datetime | None = None,
    end: datetime | None = None,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> dict:
    """Discover only verified provider telemetry in the caller's project."""
    require_project_role(db, user, project_id, "viewer")
    upper = end or datetime.now(timezone.utc)
    lower = start or upper - timedelta(hours=1)
    if lower.tzinfo is None or upper.tzinfo is None or lower >= upper:
        raise HTTPException(
            status_code=422,
            detail="Telemetry time range must be timezone-aware and start before end",
        )
    rows = db.execute(select(EvidenceRecord, Component).join(
        Component, Component.id == EvidenceRecord.component_id,
    ).where(
        EvidenceRecord.organization_id == user.organization_id,
        Component.organization_id == user.organization_id,
        Component.project_id == project_id,
        EvidenceRecord.provider == "otlp",
        EvidenceRecord.evidence_type.in_(
            ("telemetry.traces", "telemetry.metrics", "telemetry.logs"),
        ),
        EvidenceRecord.observed_at >= lower,
        EvidenceRecord.observed_at <= upper,
    ).order_by(EvidenceRecord.observed_at.desc())).all()
    services: dict[UUID, dict] = {}
    for evidence, component in rows:
        if (not is_trusted_provider_evidence(evidence, known_at=datetime.now(timezone.utc))
                or evidence.environment != component.environment
                or evidence.region != component.region):
            continue
        signal = evidence.source_metadata.get("signal")
        if signal not in {"traces", "metrics", "logs"}:
            continue
        item = services.setdefault(component.id, {
            "component_id": str(component.id),
            "project_id": str(component.project_id),
            "service_name": component.external_id,
            "environment": component.environment,
            "region": component.region,
            "counts": {"traces": 0, "metrics": 0, "logs": 0},
            "latest_observed_at": evidence.observed_at.isoformat(),
        })
        item["counts"][signal] += 1
    return {
        "project_id": str(project_id),
        "start": lower.isoformat(),
        "end": upper.isoformat(),
        "status": "connected_with_data" if services else "connected_empty",
        "services": list(services.values()),
    }


@router.get("/projects/{project_id}/telemetry/synthetic-services", tags=["telemetry"])
def synthetic_telemetry_services(
    project_id: UUID,
    start: datetime | None = None,
    end: datetime | None = None,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
) -> dict:
    """Discover explicitly classified Lab telemetry without granting it provider trust."""
    require_project_role(db, user, project_id, "viewer")
    upper = end or datetime.now(timezone.utc)
    lower = start or upper - timedelta(hours=1)
    if lower.tzinfo is None or upper.tzinfo is None or lower >= upper:
        raise HTTPException(
            status_code=422,
            detail="Telemetry time range must be timezone-aware and start before end",
        )
    rows = db.execute(select(EvidenceRecord, Component).join(
        Component, Component.id == EvidenceRecord.component_id,
    ).where(
        EvidenceRecord.organization_id == user.organization_id,
        Component.organization_id == user.organization_id,
        Component.project_id == project_id,
        EvidenceRecord.provider == "otlp",
        EvidenceRecord.authority == "synthetic",
        EvidenceRecord.source_kind == "synthetic",
        EvidenceRecord.observed_at >= lower,
        EvidenceRecord.observed_at <= upper,
    ).order_by(EvidenceRecord.observed_at.desc())).all()
    services: dict[UUID, dict] = {}
    for evidence, component in rows:
        metadata = evidence.source_metadata if isinstance(evidence.source_metadata, dict) else {}
        if (metadata.get("credential_classification") != "synthetic_lab"
                or metadata.get("classification") != "synthetic_lab_otlp"
                or metadata.get("provider_connected") is not False
                or evidence.environment != component.environment
                or evidence.region != component.region):
            continue
        signal = metadata.get("signal")
        if signal not in {"traces", "metrics", "logs"}:
            continue
        item = services.setdefault(component.id, {
            "component_id": str(component.id),
            "project_id": str(component.project_id),
            "service_name": component.external_id,
            "environment": component.environment,
            "region": component.region,
            "classification": "synthetic_lab",
            "counts": {"traces": 0, "metrics": 0, "logs": 0},
            "latest_observed_at": evidence.observed_at.isoformat(),
        })
        item["counts"][signal] += 1
    return {
        "project_id": str(project_id),
        "start": lower.isoformat(),
        "end": upper.isoformat(),
        "status": "synthetic_with_data" if services else "synthetic_empty",
        "services": list(services.values()),
    }
