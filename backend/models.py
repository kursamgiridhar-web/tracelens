from datetime import datetime, timezone
from uuid import UUID, uuid4

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
    Identity,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from backend.database import Base


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


class Organization(Base):
    __tablename__ = "organizations"
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    slug: Mapped[str] = mapped_column(String(100), unique=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    projects: Mapped[list["Project"]] = relationship(back_populates="organization")


class User(Base):
    __tablename__ = "users"
    __table_args__ = (UniqueConstraint("organization_id", "email"),)
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    email: Mapped[str] = mapped_column(String(320), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(30), nullable=False, default="member")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Project(Base):
    __tablename__ = "projects"
    __table_args__ = (UniqueConstraint("organization_id", "slug"),)
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    slug: Mapped[str] = mapped_column(String(100), nullable=False)
    organization: Mapped[Organization] = relationship(back_populates="projects")


class ProjectMembership(Base):
    __tablename__ = "project_memberships"
    __table_args__ = (
        UniqueConstraint("project_id", "user_id", name="uq_project_membership_user"),
        CheckConstraint("role IN ('project_admin','engineer','viewer')", name="ck_project_membership_role"),
    )
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    project_id: Mapped[UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    user_id: Mapped[UUID] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    role: Mapped[str] = mapped_column(String(30), nullable=False, default="viewer")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class ProjectInvitation(Base):
    __tablename__ = "project_invitations"
    __table_args__ = (
        CheckConstraint("role IN ('project_admin','engineer','viewer')", name="ck_project_invitation_role"),
        Index("ix_project_invitation_project", "organization_id", "project_id", "created_at"),
    )
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    project_id: Mapped[UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    email: Mapped[str] = mapped_column(String(320), nullable=False)
    role: Mapped[str] = mapped_column(String(30), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    accepted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class AlertIngestKey(Base):
    __tablename__ = "alert_ingest_keys"
    __table_args__ = (UniqueConstraint("project_id", "name", name="uq_alert_key_project_name"),)
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    project_id: Mapped[UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    key_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class OTLPIngestCredential(Base):
    __tablename__ = "otlp_ingest_credentials"
    __table_args__ = (
        UniqueConstraint("project_id", "name", name="uq_otlp_credential_project_name"),
        CheckConstraint(
            "trust_classification IN ('production','synthetic_lab')",
            name="ck_otlp_credential_trust_classification",
        ),
        Index("ix_otlp_ingest_credentials_project_id", "project_id"),
    )
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(
        ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False,
    )
    project_id: Mapped[UUID] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=False,
    )
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    trust_classification: Mapped[str] = mapped_column(String(30), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (
        UniqueConstraint("organization_id", "provider", "external_id", name="uq_alert_provider_external"),
        CheckConstraint("status IN ('active','acknowledged','resolved')", name="ck_alert_status"),
        Index("ix_alert_project_received", "organization_id", "project_id", "received_at"),
        Index("ix_alert_fingerprint_active", "project_id", "component_id", "fingerprint", "status"),
    )
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    project_id: Mapped[UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    component_id: Mapped[UUID] = mapped_column(ForeignKey("components.id", ondelete="CASCADE"), nullable=False)
    incident_id: Mapped[UUID | None] = mapped_column(ForeignKey("incidents.id", ondelete="SET NULL"))
    provider: Mapped[str] = mapped_column(String(100), nullable=False)
    external_id: Mapped[str] = mapped_column(String(300), nullable=False)
    fingerprint: Mapped[str] = mapped_column(String(128), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    severity: Mapped[str] = mapped_column(String(30), nullable=False, default="warning")
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="active")
    occurrence_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    acknowledged_by: Mapped[UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))


class FollowUp(Base):
    __tablename__ = "follow_ups"
    __table_args__ = (
        CheckConstraint("status IN ('open','in_progress','done','cancelled')", name="ck_followup_status"),
        Index("ix_followups_project_status", "organization_id", "project_id", "status", "due_at"),
    )
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    project_id: Mapped[UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    incident_id: Mapped[UUID] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="open")
    assignee_id: Mapped[UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_by: Mapped[UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class Incident(Base):
    __tablename__ = "incidents"
    __table_args__ = (
        Index("ix_incidents_org_created", "organization_id", "created_at"),
        UniqueConstraint("id", "organization_id", "project_id", name="uq_incident_scope_identity"),
    )
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    project_id: Mapped[UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="open")
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now_utc)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Component(Base):
    __tablename__ = "components"
    __table_args__ = (
        UniqueConstraint("project_id", "external_id"),
        UniqueConstraint("id", "organization_id", "project_id", name="uq_component_scope_identity"),
    )
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    project_id: Mapped[UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), index=True)
    external_id: Mapped[str] = mapped_column(String(200), nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    kind: Mapped[str] = mapped_column(String(80), nullable=False)
    environment: Mapped[str] = mapped_column(String(100), nullable=False, default="production")
    region: Mapped[str | None] = mapped_column(String(100))
    attributes: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)


class EvidenceRecord(Base):
    __tablename__ = "evidence_records"
    __table_args__ = (
        Index("ix_evidence_org_observed", "organization_id", "observed_at"),
        Index("ix_evidence_scoped_observed", "organization_id", "component_id", "environment", "region", "observed_at"),
        CheckConstraint("authority IN ('authoritative','corroborated','unverified','synthetic')", name="ck_evidence_authority"),
        CheckConstraint("source_kind IN ('provider','human','llm','synthetic')", name="ck_evidence_source_kind"),
        CheckConstraint("authority != 'authoritative' OR (source_kind = 'provider' AND verified_at IS NOT NULL)", name="ck_authoritative_evidence_provenance"),
        CheckConstraint("confidence IS NULL OR (confidence >= 0 AND confidence <= 1)", name="ck_evidence_confidence_range"),
    )
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), index=True)
    incident_id: Mapped[UUID | None] = mapped_column(ForeignKey("incidents.id", ondelete="SET NULL"), index=True)
    component_id: Mapped[UUID | None] = mapped_column(ForeignKey("components.id", ondelete="SET NULL"), index=True)
    provider: Mapped[str] = mapped_column(String(100), nullable=False)
    source_ref: Mapped[str] = mapped_column(String(500), nullable=False)
    evidence_type: Mapped[str] = mapped_column(String(100), nullable=False)
    payload: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("clock_timestamp()"))
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    authority: Mapped[str] = mapped_column(String(30), nullable=False, default="unverified")
    source_kind: Mapped[str] = mapped_column(String(30), nullable=False, default="human")
    environment: Mapped[str | None] = mapped_column(String(100))
    region: Mapped[str | None] = mapped_column(String(100))
    source_metadata: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    confidence: Mapped[float | None] = mapped_column(Float)
    content_hash: Mapped[str | None] = mapped_column(String(64))


class ArchitectureEvent(Base):
    __tablename__ = "architecture_events"
    __table_args__ = (
        Index("ix_arch_events_scope_valid", "organization_id", "component_id", "environment", "region", "valid_from", "sequence_no"),
        Index("ix_arch_events_scope_recorded", "organization_id", "component_id", "environment", "region", "recorded_at"),
        CheckConstraint(
            "event_kind IN ('attribute_set','attribute_removed','dependency_added','dependency_removed','identity_changed')",
            name="ck_arch_event_kind",
        ),
        CheckConstraint(
            "(event_kind IN ('attribute_set','attribute_removed') AND attribute_path IS NOT NULL) OR "
            "(event_kind IN ('dependency_added','dependency_removed') AND related_component_id IS NOT NULL) OR "
            "(event_kind = 'identity_changed' AND identity_value IS NOT NULL)",
            name="ck_arch_event_payload_shape",
        ),
    )
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    project_id: Mapped[UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    component_id: Mapped[UUID] = mapped_column(ForeignKey("components.id", ondelete="RESTRICT"), nullable=False)
    environment: Mapped[str] = mapped_column(String(100), nullable=False)
    region: Mapped[str | None] = mapped_column(String(100))
    event_kind: Mapped[str] = mapped_column(String(40), nullable=False)
    attribute_path: Mapped[str | None] = mapped_column(String(300))
    value: Mapped[dict | list | str | int | float | bool | None] = mapped_column(JSONB)
    related_component_id: Mapped[UUID | None] = mapped_column(ForeignKey("components.id", ondelete="RESTRICT"))
    identity_value: Mapped[str | None] = mapped_column(String(300))
    valid_from: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("clock_timestamp()"), nullable=False)
    sequence_no: Mapped[int] = mapped_column(BigInteger, Identity(), nullable=False, unique=True)
    supersedes_event_id: Mapped[UUID | None] = mapped_column(ForeignKey("architecture_events.id", ondelete="RESTRICT"))
    evidence_id: Mapped[UUID] = mapped_column(ForeignKey("evidence_records.id", ondelete="RESTRICT"), nullable=False)
    actor_user_id: Mapped[UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    note: Mapped[str | None] = mapped_column(Text)


class Remediation(Base):
    __tablename__ = "remediations"
    __table_args__ = (
        UniqueConstraint("id", "organization_id", "project_id", name="uq_remediation_scope_identity"),
        Index("ix_remediations_org_project", "organization_id", "project_id"),
        Index(
            "ix_remediations_search",
            text(
                "to_tsvector('english'::regconfig, "
                "(title::text || ' '::text) || strategy)"
            ),
            postgresql_using="gin",
        ),
    )
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    project_id: Mapped[UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    strategy: Mapped[str] = mapped_column(Text, nullable=False)
    root_cause_confidence: Mapped[float | None] = mapped_column(Float)
    historical_success_rate: Mapped[float | None] = mapped_column(Float)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("clock_timestamp()"), nullable=False)


class OperationalAssumption(Base):
    __tablename__ = "operational_assumptions"
    __table_args__ = (
        Index("ix_assumptions_remediation_component", "remediation_id", "component_id"),
        CheckConstraint("origin IN ('explicit','implicit')", name="ck_assumption_origin"),
        CheckConstraint("lifecycle_status IN ('candidate','evidence_linked','corroborated','accepted','rejected')", name="ck_assumption_lifecycle"),
        CheckConstraint("predicate_target IN ('attribute','dependency')", name="ck_assumption_target"),
        CheckConstraint("operator IN ('equals','not_equals','in','exists','absent')", name="ck_assumption_operator"),
        CheckConstraint("freshness_ttl_seconds > 0", name="ck_assumption_ttl_positive"),
    )
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    project_id: Mapped[UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    remediation_id: Mapped[UUID] = mapped_column(ForeignKey("remediations.id", ondelete="CASCADE"), nullable=False)
    component_id: Mapped[UUID] = mapped_column(ForeignKey("components.id", ondelete="RESTRICT"), nullable=False)
    environment: Mapped[str] = mapped_column(String(100), nullable=False)
    region: Mapped[str | None] = mapped_column(String(100))
    precondition_key: Mapped[str] = mapped_column(String(100), nullable=False)
    origin: Mapped[str] = mapped_column(String(20), nullable=False)
    lifecycle_status: Mapped[str] = mapped_column(String(30), nullable=False, default="candidate")
    predicate_target: Mapped[str] = mapped_column(String(20), nullable=False)
    attribute_path: Mapped[str | None] = mapped_column(String(300))
    related_component_id: Mapped[UUID | None] = mapped_column(ForeignKey("components.id", ondelete="RESTRICT"))
    operator: Mapped[str] = mapped_column(String(20), nullable=False)
    expected: Mapped[dict | list | str | int | float | bool | None] = mapped_column(JSONB)
    freshness_ttl_seconds: Mapped[int] = mapped_column(Integer, nullable=False)
    required: Mapped[bool] = mapped_column(nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("clock_timestamp()"), nullable=False)


class AssumptionSource(Base):
    __tablename__ = "assumption_sources"
    __table_args__ = (
        CheckConstraint("evidence_id IS NOT NULL OR incident_id IS NOT NULL", name="ck_assumption_source_has_ref"),
        UniqueConstraint("assumption_id", "evidence_id", name="uq_assumption_source_evidence"),
        UniqueConstraint("assumption_id", "incident_id", name="uq_assumption_source_incident"),
    )
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    assumption_id: Mapped[UUID] = mapped_column(ForeignKey("operational_assumptions.id", ondelete="CASCADE"), nullable=False)
    evidence_id: Mapped[UUID | None] = mapped_column(ForeignKey("evidence_records.id", ondelete="RESTRICT"))
    incident_id: Mapped[UUID | None] = mapped_column(ForeignKey("incidents.id", ondelete="RESTRICT"))
    source_ref: Mapped[str] = mapped_column(String(500), nullable=False)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("clock_timestamp()"), nullable=False)


class AssumptionLifecycleEvent(Base):
    __tablename__ = "assumption_lifecycle_events"
    __table_args__ = (Index("ix_assumption_lifecycle_history", "assumption_id", "recorded_at"),)
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    assumption_id: Mapped[UUID] = mapped_column(ForeignKey("operational_assumptions.id", ondelete="RESTRICT"), nullable=False)
    from_status: Mapped[str | None] = mapped_column(String(30))
    to_status: Mapped[str] = mapped_column(String(30), nullable=False)
    actor_user_id: Mapped[UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("clock_timestamp()"), nullable=False)


class VerificationResult(Base):
    __tablename__ = "verification_results"
    __table_args__ = (
        CheckConstraint("verdict IN ('APPLICABLE','CONTRADICTED','REQUIRES_REVALIDATION')", name="ck_verification_verdict"),
        Index("ix_verification_org_evaluated", "organization_id", "evaluated_at"),
    )
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    remediation_id: Mapped[UUID] = mapped_column(ForeignKey("remediations.id", ondelete="RESTRICT"), nullable=False)
    component_id: Mapped[UUID] = mapped_column(ForeignKey("components.id", ondelete="RESTRICT"), nullable=False)
    incident_id: Mapped[UUID | None] = mapped_column(ForeignKey("incidents.id", ondelete="SET NULL"))
    actor_user_id: Mapped[UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    environment: Mapped[str] = mapped_column(String(100), nullable=False)
    region: Mapped[str | None] = mapped_column(String(100))
    verdict: Mapped[str] = mapped_column(String(30), nullable=False)
    explanation: Mapped[dict] = mapped_column(JSONB, nullable=False)
    policy_version: Mapped[str] = mapped_column(String(50), nullable=False)
    evaluated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class InvestigationRun(Base):
    """Tenant-scoped, auditable result of one incident investigation."""
    __tablename__ = "investigation_runs"
    __table_args__ = (
        Index("ix_investigations_org_created", "organization_id", "created_at"),
        UniqueConstraint("id", "organization_id", "project_id", "incident_id", "component_id",
                         name="uq_investigation_attempt_scope_identity"),
        CheckConstraint("status IN ('completed','failed')", name="ck_investigation_status"),
    )
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    project_id: Mapped[UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    incident_id: Mapped[UUID] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False)
    component_id: Mapped[UUID] = mapped_column(ForeignKey("components.id", ondelete="CASCADE"), nullable=False)
    actor_user_id: Mapped[UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="completed")
    report: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("clock_timestamp()"), nullable=False)


class InvestigationJob(Base):
    __tablename__ = "investigation_jobs"
    __table_args__ = (
        CheckConstraint("status IN ('queued','running','completed','failed')", name="ck_investigation_job_status"),
        Index("ix_investigation_jobs_queue", "status", "created_at"),
    )
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    project_id: Mapped[UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    incident_id: Mapped[UUID] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False)
    component_id: Mapped[UUID] = mapped_column(ForeignKey("components.id", ondelete="CASCADE"), nullable=False)
    actor_user_id: Mapped[UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    request: Mapped[dict] = mapped_column(JSONB, nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="queued")
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error: Mapped[str | None] = mapped_column(String(1000))
    investigation_id: Mapped[UUID | None] = mapped_column(ForeignKey("investigation_runs.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class IncidentOutcome(Base):
    """Confirmed incident learning, durably recorded before external memory retention."""
    __tablename__ = "incident_outcomes"
    __table_args__ = (
        UniqueConstraint("organization_id", "incident_id", name="uq_outcome_org_incident"),
        UniqueConstraint("id", "organization_id", "project_id", name="uq_outcome_scope_identity"),
        UniqueConstraint("id", "organization_id", "project_id", "incident_id", "component_id",
                         name="uq_outcome_attempt_scope_identity"),
        Index("ix_outcomes_org_confirmed", "organization_id", "confirmed_at"),
        CheckConstraint("memory_status IN ('pending','retained','not_configured','failed','skipped')", name="ck_outcome_memory_status"),
        CheckConstraint("memory_scope IN ('project','organization')", name="ck_outcome_memory_scope"),
    )
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    project_id: Mapped[UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    incident_id: Mapped[UUID] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), nullable=False)
    component_id: Mapped[UUID] = mapped_column(ForeignKey("components.id", ondelete="CASCADE"), nullable=False)
    confirmed_by: Mapped[UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    root_cause: Mapped[str] = mapped_column(Text, nullable=False)
    remediation: Mapped[str] = mapped_column(Text, nullable=False)
    outcome: Mapped[str] = mapped_column(Text, nullable=False)
    lessons: Mapped[str] = mapped_column(Text, nullable=False, default="")
    memory_status: Mapped[str] = mapped_column(String(30), nullable=False, default="pending")
    memory_scope: Mapped[str] = mapped_column(String(30), nullable=False, default="project", server_default="project")
    memory_id: Mapped[str | None] = mapped_column(String(300))
    memory_error: Mapped[str | None] = mapped_column(String(1000))
    confirmed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("clock_timestamp()"), nullable=False)
    memory_attempted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    current_approved_memory_version: Mapped[int | None] = mapped_column(Integer)


class IncidentOutcomeVersion(Base):
    """Immutable, auditable structured snapshot of one approved outcome version."""
    __tablename__ = "incident_outcome_versions"
    __table_args__ = (
        UniqueConstraint("outcome_id", "version", name="uq_outcome_memory_version"),
        UniqueConstraint("source_correction_proposal_id", name="uq_outcome_version_correction_proposal"),
        UniqueConstraint("outcome_id", "version", "organization_id", "project_id",
                         name="uq_outcome_version_scope"),
        CheckConstraint("version > 0", name="ck_outcome_memory_version_positive"),
        CheckConstraint("review_status IN ('approved','superseded')", name="ck_outcome_memory_review_status"),
        ForeignKeyConstraint(
            ["outcome_id", "organization_id", "project_id"],
            ["incident_outcomes.id", "incident_outcomes.organization_id", "incident_outcomes.project_id"],
            name="fk_outcome_version_scope", ondelete="CASCADE",
        ),
        Index("ix_outcome_versions_project_created", "organization_id", "project_id", "created_at"),
    )
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    outcome_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    project_id: Mapped[UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    source_investigation_run_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("investigation_runs.id", ondelete="SET NULL"),
    )
    source_correction_proposal_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("memory_correction_proposals.id", ondelete="RESTRICT"),
    )
    snapshot: Mapped[dict] = mapped_column(JSONB, nullable=False)
    review_status: Mapped[str] = mapped_column(String(20), nullable=False, default="approved")
    change_reason: Mapped[str] = mapped_column(Text, nullable=False, default="initial confirmed outcome")
    actor_user_id: Mapped[UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("clock_timestamp()"), nullable=False)


class MemoryRetentionJob(Base):
    """Durable idempotent Hindsight delivery state for one outcome version."""
    __tablename__ = "memory_retention_jobs"
    __table_args__ = (
        UniqueConstraint("outcome_id", "memory_version", name="uq_memory_retention_outcome_version"),
        ForeignKeyConstraint(
            ["outcome_id", "memory_version", "organization_id", "project_id"],
            ["incident_outcome_versions.outcome_id", "incident_outcome_versions.version",
             "incident_outcome_versions.organization_id", "incident_outcome_versions.project_id"],
            name="fk_memory_retention_version", ondelete="CASCADE",
        ),
        CheckConstraint("status IN ('queued','leased','retry_wait','succeeded','blocked','failed','skipped','reconciliation_required')", name="ck_memory_retention_status"),
        CheckConstraint("attempt_count >= 0", name="ck_memory_retention_attempt_count"),
        Index("ix_memory_retention_due", "status", "available_at", "created_at"),
        Index("ix_memory_retention_lease_expiry", "status", "lease_expires_at"),
    )
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    outcome_id: Mapped[UUID] = mapped_column(ForeignKey("incident_outcomes.id", ondelete="CASCADE"), nullable=False)
    memory_version: Mapped[int] = mapped_column(Integer, nullable=False)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    project_id: Mapped[UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="queued")
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    available_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=text("clock_timestamp()"))
    lease_owner: Mapped[str | None] = mapped_column(String(200))
    lease_token: Mapped[str | None] = mapped_column(String(64))
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error_code: Mapped[str | None] = mapped_column(String(100))
    provider_document_id: Mapped[str | None] = mapped_column(String(300))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("clock_timestamp()"), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("clock_timestamp()"), nullable=False)


class MemoryCritique(Base):
    """Immutable advisory review of one persisted outcome version."""
    __tablename__ = "memory_critiques"
    __table_args__ = (
        UniqueConstraint("id", "organization_id", "project_id", name="uq_memory_critique_scope"),
        ForeignKeyConstraint(
            ["outcome_id", "memory_version", "organization_id", "project_id"],
            ["incident_outcome_versions.outcome_id", "incident_outcome_versions.version",
             "incident_outcome_versions.organization_id", "incident_outcome_versions.project_id"],
            name="fk_memory_critique_version_scope", ondelete="CASCADE",
        ),
        CheckConstraint("status IN ('completed','unavailable')", name="ck_memory_critique_status"),
        Index("ix_memory_critiques_outcome_version", "organization_id", "project_id", "outcome_id", "memory_version", "created_at"),
    )
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    project_id: Mapped[UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    outcome_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    memory_version: Mapped[int] = mapped_column(Integer, nullable=False)
    requesting_actor_id: Mapped[UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    deterministic_checks: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    llm_summary: Mapped[str | None] = mapped_column(Text)
    llm_findings: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    status: Mapped[str] = mapped_column(String(20), nullable=False)
    model: Mapped[str | None] = mapped_column(String(100))
    prompt_version: Mapped[str] = mapped_column(String(40), nullable=False)
    schema_version: Mapped[str] = mapped_column(String(40), nullable=False)
    failure_code: Mapped[str | None] = mapped_column(String(80))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("clock_timestamp()"), nullable=False)


class MemoryCorrectionProposal(Base):
    """Submitted correction content and human decision for an outcome version."""
    __tablename__ = "memory_correction_proposals"
    __table_args__ = (
        UniqueConstraint("id", "organization_id", "project_id", name="uq_memory_proposal_scope"),
        UniqueConstraint("outcome_id", "resulting_version", name="uq_memory_proposal_result_version"),
        ForeignKeyConstraint(
            ["outcome_id", "organization_id", "project_id"],
            ["incident_outcomes.id", "incident_outcomes.organization_id", "incident_outcomes.project_id"],
            name="fk_memory_proposal_outcome_scope", ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["outcome_id", "base_version", "organization_id", "project_id"],
            ["incident_outcome_versions.outcome_id", "incident_outcome_versions.version",
             "incident_outcome_versions.organization_id", "incident_outcome_versions.project_id"],
            name="fk_memory_proposal_base_version_scope", ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["critique_id", "organization_id", "project_id"],
            ["memory_critiques.id", "memory_critiques.organization_id", "memory_critiques.project_id"],
            name="fk_memory_proposal_critique_scope", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["outcome_id", "resulting_version", "organization_id", "project_id"],
            ["incident_outcome_versions.outcome_id", "incident_outcome_versions.version",
             "incident_outcome_versions.organization_id", "incident_outcome_versions.project_id"],
            name="fk_memory_proposal_result_version_scope", ondelete="RESTRICT",
        ),
        CheckConstraint("status IN ('pending_review','approved','rejected','stale')", name="ck_memory_proposal_status"),
        CheckConstraint(
            "(status = 'approved' AND resulting_version IS NOT NULL) OR "
            "(status <> 'approved' AND resulting_version IS NULL)",
            name="ck_memory_proposal_result_approved",
        ),
        Index("ix_memory_proposals_outcome_status", "organization_id", "project_id", "outcome_id", "status", "submitted_at"),
    )
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    project_id: Mapped[UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    outcome_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    base_version: Mapped[int] = mapped_column(Integer, nullable=False)
    proposed_snapshot: Mapped[dict] = mapped_column(JSONB, nullable=False)
    change_reason: Mapped[str] = mapped_column(Text, nullable=False)
    critique_id: Mapped[UUID | None] = mapped_column(PGUUID(as_uuid=True))
    submitted_by: Mapped[UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    reviewed_by: Mapped[UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    submitted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("clock_timestamp()"), nullable=False)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    decision_reason: Mapped[str | None] = mapped_column(Text)
    resulting_version: Mapped[int | None] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(30), nullable=False, default="pending_review")


class RemediationAttempt(Base):
    """An immutable, predeclared plan for one specifically scoped remediation attempt."""
    __tablename__ = "remediation_attempts"
    __table_args__ = (
        UniqueConstraint("id", "organization_id", "project_id",
                         name="uq_remediation_attempt_scope_identity"),
        UniqueConstraint("id", "organization_id", "project_id", "component_id", name="uq_remediation_attempt_scope"),
        UniqueConstraint("id", "organization_id", "project_id", "incident_id", "component_id",
                         name="uq_remediation_attempt_incident_scope"),
        ForeignKeyConstraint(
            ["remediation_id", "organization_id", "project_id"],
            ["remediations.id", "remediations.organization_id", "remediations.project_id"],
            name="fk_attempt_remediation_scope", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["incident_id", "organization_id", "project_id"],
            ["incidents.id", "incidents.organization_id", "incidents.project_id"],
            name="fk_attempt_incident_scope", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["component_id", "organization_id", "project_id"],
            ["components.id", "components.organization_id", "components.project_id"],
            name="fk_attempt_component_scope", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["investigation_run_id", "organization_id", "project_id", "incident_id", "component_id"],
            ["investigation_runs.id", "investigation_runs.organization_id", "investigation_runs.project_id",
             "investigation_runs.incident_id", "investigation_runs.component_id"],
            name="fk_attempt_investigation_scope", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["outcome_id", "organization_id", "project_id", "incident_id", "component_id"],
            ["incident_outcomes.id", "incident_outcomes.organization_id", "incident_outcomes.project_id",
             "incident_outcomes.incident_id", "incident_outcomes.component_id"],
            name="fk_attempt_outcome_scope", ondelete="RESTRICT",
        ),
        Index("ix_remediation_attempt_scope_created", "organization_id", "project_id", "component_id", "created_at"),
    )
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    project_id: Mapped[UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    remediation_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    incident_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    component_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    investigation_run_id: Mapped[UUID | None] = mapped_column(PGUUID(as_uuid=True))
    outcome_id: Mapped[UUID | None] = mapped_column(PGUUID(as_uuid=True))
    environment: Mapped[str] = mapped_column(String(100), nullable=False)
    region: Mapped[str | None] = mapped_column(String(100))
    plan_snapshot: Mapped[dict] = mapped_column(JSONB, nullable=False)
    plan_created_by: Mapped[UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("clock_timestamp()"), nullable=False)


class RemediationExecutionReport(Base):
    """Append-only report that an action was attempted; not execution proof by itself."""
    __tablename__ = "remediation_execution_reports"
    __table_args__ = (
        UniqueConstraint("id", "attempt_id", "organization_id", "project_id", name="uq_execution_report_scope"),
        UniqueConstraint("attempt_id", "report_number", name="uq_execution_report_number"),
        ForeignKeyConstraint(
            ["attempt_id", "organization_id", "project_id"],
            ["remediation_attempts.id", "remediation_attempts.organization_id", "remediation_attempts.project_id"],
            name="fk_execution_report_attempt_scope", ondelete="RESTRICT",
        ),
        CheckConstraint("report_number > 0", name="ck_execution_report_number_positive"),
        CheckConstraint("execution_result IN ('succeeded','failed','rolled_back','partial','unknown')", name="ck_execution_report_result"),
        Index("ix_execution_reports_attempt", "organization_id", "project_id", "attempt_id", "report_number"),
    )
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    attempt_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    project_id: Mapped[UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    report_number: Mapped[int] = mapped_column(Integer, nullable=False)
    executor_label: Mapped[str] = mapped_column(String(300), nullable=False)
    executor_user_id: Mapped[UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    reported_by: Mapped[UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    executed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    execution_result: Mapped[str] = mapped_column(String(30), nullable=False)
    details: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_ids: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("clock_timestamp()"), nullable=False)


class RemediationExecutionDecision(Base):
    """Append-only independent confirmation or dispute of one execution report."""
    __tablename__ = "remediation_execution_decisions"
    __table_args__ = (
        UniqueConstraint("attempt_id", "decision_number", name="uq_execution_decision_number"),
        ForeignKeyConstraint(
            ["report_id", "attempt_id", "organization_id", "project_id"],
            ["remediation_execution_reports.id", "remediation_execution_reports.attempt_id",
             "remediation_execution_reports.organization_id", "remediation_execution_reports.project_id"],
            name="fk_execution_decision_report_scope", ondelete="RESTRICT",
        ),
        CheckConstraint("decision_number > 0", name="ck_execution_decision_number_positive"),
        CheckConstraint("decision IN ('confirmed','disputed')", name="ck_execution_decision_value"),
        Index("ix_execution_decision_report", "organization_id", "project_id", "attempt_id", "report_id", "decision_number"),
    )
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    report_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    attempt_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    project_id: Mapped[UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    decision_number: Mapped[int] = mapped_column(Integer, nullable=False)
    decision: Mapped[str] = mapped_column(String(20), nullable=False)
    reviewer_id: Mapped[UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_ids: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    decided_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("clock_timestamp()"), nullable=False)


class IncidentRelationship(Base):
    """Immutable candidate linking a later incident to an execution attempt."""
    __tablename__ = "incident_relationships"
    __table_args__ = (
        UniqueConstraint("id", "organization_id", "project_id", name="uq_incident_relationship_scope"),
        ForeignKeyConstraint(
            ["origin_incident_id", "organization_id", "project_id"],
            ["incidents.id", "incidents.organization_id", "incidents.project_id"],
            name="fk_incident_relationship_origin_scope", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["later_incident_id", "organization_id", "project_id"],
            ["incidents.id", "incidents.organization_id", "incidents.project_id"],
            name="fk_incident_relationship_later_scope", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["component_id", "organization_id", "project_id"],
            ["components.id", "components.organization_id", "components.project_id"],
            name="fk_incident_relationship_component_scope", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["attempt_id", "organization_id", "project_id", "origin_incident_id", "component_id"],
            ["remediation_attempts.id", "remediation_attempts.organization_id",
             "remediation_attempts.project_id", "remediation_attempts.incident_id",
             "remediation_attempts.component_id"],
            name="fk_incident_relationship_attempt_scope", ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["execution_report_id", "attempt_id", "organization_id", "project_id"],
            ["remediation_execution_reports.id", "remediation_execution_reports.attempt_id",
             "remediation_execution_reports.organization_id", "remediation_execution_reports.project_id"],
            name="fk_incident_relationship_execution_report_scope", ondelete="RESTRICT",
        ),
        CheckConstraint("origin_incident_id <> later_incident_id", name="ck_incident_relationship_not_self"),
        CheckConstraint("proposed_type IN ('exact_duplicate','related_recurrence','different_root_cause','uncertain')", name="ck_incident_relationship_type"),
        Index("ix_incident_relationship_attempt", "organization_id", "project_id", "attempt_id", "created_at"),
    )
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    project_id: Mapped[UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    origin_incident_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    later_incident_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    attempt_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    execution_report_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    component_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    environment: Mapped[str] = mapped_column(String(100), nullable=False)
    region: Mapped[str | None] = mapped_column(String(100))
    proposed_type: Mapped[str] = mapped_column(String(30), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    matching_characteristics: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    evidence_ids: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    proposed_by: Mapped[UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("clock_timestamp()"), nullable=False)


class IncidentRelationshipDecision(Base):
    """Append-only authorized human review of a proposed incident relationship."""
    __tablename__ = "incident_relationship_decisions"
    __table_args__ = (
        UniqueConstraint("relationship_id", "decision_number", name="uq_incident_relationship_decision_number"),
        ForeignKeyConstraint(
            ["relationship_id", "organization_id", "project_id"],
            ["incident_relationships.id", "incident_relationships.organization_id", "incident_relationships.project_id"],
            name="fk_incident_relationship_decision_scope", ondelete="RESTRICT",
        ),
        CheckConstraint("decision_number > 0", name="ck_incident_relationship_decision_number_positive"),
        CheckConstraint("decision IN ('confirmed_exact_recurrence','confirmed_related_recurrence','rejected')",
                        name="ck_incident_relationship_decision_value"),
    )
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    relationship_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    project_id: Mapped[UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    decision_number: Mapped[int] = mapped_column(Integer, nullable=False)
    decision: Mapped[str] = mapped_column(String(40), nullable=False)
    reviewer_id: Mapped[UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_ids: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    decided_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("clock_timestamp()"), nullable=False)


class RemediationEffectivenessReview(Base):
    """Immutable deterministic evaluation snapshot for one confirmed execution report."""
    __tablename__ = "remediation_effectiveness_reviews"
    __table_args__ = (
        UniqueConstraint("attempt_id", "evaluation_number", name="uq_effectiveness_attempt_evaluation"),
        ForeignKeyConstraint(
            ["report_id", "attempt_id", "organization_id", "project_id"],
            ["remediation_execution_reports.id", "remediation_execution_reports.attempt_id",
             "remediation_execution_reports.organization_id", "remediation_execution_reports.project_id"],
            name="fk_effectiveness_report_scope", ondelete="RESTRICT",
        ),
        CheckConstraint("evaluation_number > 0", name="ck_effectiveness_evaluation_number_positive"),
        CheckConstraint("status IN ('not_yet_evaluated','effective','ineffective','failed','recurred','partially_effective','inconclusive')",
                        name="ck_effectiveness_status"),
        Index("ix_effectiveness_attempt_history", "organization_id", "project_id", "attempt_id", "evaluation_number"),
    )
    id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), primary_key=True, default=uuid4)
    attempt_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    report_id: Mapped[UUID] = mapped_column(PGUUID(as_uuid=True), nullable=False)
    organization_id: Mapped[UUID] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    project_id: Mapped[UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"), nullable=False)
    evaluation_number: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(30), nullable=False)
    plan_snapshot: Mapped[dict] = mapped_column(JSONB, nullable=False)
    observation_window: Mapped[dict] = mapped_column(JSONB, nullable=False)
    baseline_measurements: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    post_measurements: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    coverage: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    evidence_ids: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    recurrence_relationship_ids: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    reasons: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    evaluated_by: Mapped[UUID | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
    evaluated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=text("clock_timestamp()"), nullable=False)
