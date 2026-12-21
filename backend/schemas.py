import re
from datetime import datetime
from math import isfinite
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator, model_validator


class RegisterRequest(BaseModel):
    organization_name: str = Field(min_length=2, max_length=200)
    organization_slug: str = Field(pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$", max_length=100)
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)


class LoginRequest(BaseModel):
    organization_slug: str = Field(min_length=1, max_length=100)
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class TokenResponse(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int


class OrganizationResponse(BaseModel):
    id: UUID
    name: str
    slug: str
    model_config = ConfigDict(from_attributes=True)


class ProjectCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    slug: str = Field(pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$", max_length=100)


class ProjectResponse(ProjectCreate):
    id: UUID
    organization_id: UUID
    model_config = ConfigDict(from_attributes=True)


class ProjectInvitationCreate(BaseModel):
    project_id: UUID
    email: EmailStr
    role: Literal["project_admin", "engineer", "viewer"] = "viewer"


class ProjectInvitationResponse(BaseModel):
    id: UUID
    email: EmailStr
    role: str
    project_id: UUID
    invitation_token: str
    expires_at: datetime


class ProjectInvitationAccept(BaseModel):
    invitation_token: str = Field(min_length=32, max_length=128)
    password: str = Field(min_length=12, max_length=128)


class ProjectMembershipResponse(BaseModel):
    user_id: UUID
    email: EmailStr
    project_id: UUID
    role: str


class AlertIngestKeyCreate(BaseModel):
    project_id: UUID
    name: str = Field(min_length=2, max_length=100)


class AlertIngestKeyResponse(BaseModel):
    id: UUID
    project_id: UUID
    name: str
    ingest_key: str
    created_at: datetime


class OTLPIngestCredentialCreate(BaseModel):
    project_id: UUID
    name: str = Field(min_length=2, max_length=100)
    trust_classification: Literal["production", "synthetic_lab"]
    expires_in_days: int = Field(default=90, ge=1, le=365)


class OTLPIngestCredentialResponse(BaseModel):
    id: UUID
    project_id: UUID
    name: str
    trust_classification: Literal["production", "synthetic_lab"]
    credential: str
    expires_at: datetime
    created_at: datetime


class AlertIngestCreate(BaseModel):
    external_id: str = Field(min_length=1, max_length=300)
    component_id: UUID
    fingerprint: str = Field(min_length=1, max_length=128)
    title: str = Field(min_length=1, max_length=300)
    description: str = Field(default="", max_length=10000)
    severity: Literal["critical", "warning", "info"] = "warning"
    starts_at: datetime | None = None
    payload: dict[str, Any] = Field(default_factory=dict)


class AlertResponse(BaseModel):
    id: UUID
    project_id: UUID
    component_id: UUID
    incident_id: UUID | None
    provider: str
    external_id: str
    fingerprint: str
    title: str
    description: str
    severity: str
    status: str
    occurrence_count: int
    received_at: datetime
    last_seen_at: datetime
    model_config = ConfigDict(from_attributes=True)


class FollowUpCreate(BaseModel):
    incident_id: UUID
    title: str = Field(min_length=2, max_length=300)
    description: str = Field(default="", max_length=10000)
    assignee_id: UUID | None = None
    due_at: datetime | None = None


class FollowUpUpdate(BaseModel):
    status: Literal["open", "in_progress", "done", "cancelled"] | None = None
    assignee_id: UUID | None = None
    due_at: datetime | None = None


class FollowUpResponse(BaseModel):
    id: UUID
    project_id: UUID
    incident_id: UUID
    title: str
    description: str
    status: str
    assignee_id: UUID | None
    created_by: UUID | None
    due_at: datetime | None
    created_at: datetime
    updated_at: datetime
    model_config = ConfigDict(from_attributes=True)


class InvestigationJobResponse(BaseModel):
    id: UUID
    project_id: UUID
    incident_id: UUID
    component_id: UUID
    status: str
    attempts: int
    error: str | None
    investigation_id: UUID | None
    created_at: datetime
    updated_at: datetime
    model_config = ConfigDict(from_attributes=True)


class IncidentCreate(BaseModel):
    project_id: UUID
    title: str = Field(min_length=1, max_length=300)
    description: str = Field(default="", max_length=20000)
    occurred_at: datetime | None = None


class IncidentResponse(BaseModel):
    id: UUID
    organization_id: UUID
    project_id: UUID
    title: str
    description: str
    status: str
    occurred_at: datetime
    model_config = ConfigDict(from_attributes=True)


class IncidentOutcomeCreate(BaseModel):
    component_id: UUID
    source_investigation_run_id: UUID | None = None
    root_cause: str = Field(min_length=5, max_length=10000)
    remediation: str = Field(min_length=3, max_length=10000)
    outcome: str = Field(min_length=3, max_length=5000)
    lessons: str = Field(default="", max_length=10000)
    share_organization_wide: bool = False


class IncidentOutcomeResponse(BaseModel):
    id: UUID
    project_id: UUID
    incident_id: UUID
    component_id: UUID
    root_cause: str
    remediation: str
    outcome: str
    lessons: str
    memory_status: str
    retention_status: str | None = None
    current_approved_memory_version: int | None = None
    memory_scope: Literal["project", "organization"]
    memory_id: str | None
    memory_error: str | None
    confirmed_at: datetime
    model_config = ConfigDict(from_attributes=True)


class MemoryCritiqueCreate(BaseModel):
    memory_version: int = Field(ge=1)


class MemoryCritiqueResponse(BaseModel):
    id: UUID
    organization_id: UUID
    project_id: UUID
    outcome_id: UUID
    memory_version: int
    requesting_actor_id: UUID | None
    deterministic_checks: list[dict[str, Any]]
    llm_summary: str | None
    llm_findings: list[dict[str, Any]]
    status: Literal["completed", "unavailable"]
    model: str | None
    prompt_version: str
    schema_version: str
    failure_code: str | None
    created_at: datetime
    model_config = ConfigDict(from_attributes=True)


class MemoryCorrectionProposalCreate(BaseModel):
    base_version: int = Field(ge=1)
    root_cause: str | None = Field(default=None, min_length=5, max_length=10000)
    remediation: str | None = Field(default=None, min_length=3, max_length=10000)
    outcome: str | None = Field(default=None, min_length=3, max_length=5000)
    lessons: str | None = Field(default=None, max_length=10000)
    share_organization_wide: bool | None = None
    change_reason: str = Field(min_length=3, max_length=2000)
    critique_id: UUID | None = None

    @model_validator(mode="after")
    def require_change(self) -> "MemoryCorrectionProposalCreate":
        if not any(getattr(self, key) is not None for key in (
            "root_cause", "remediation", "outcome", "lessons", "share_organization_wide",
        )):
            raise ValueError("at least one correction field or explicit sharing decision is required")
        return self


class MemoryCorrectionDecision(BaseModel):
    reason: str = Field(min_length=3, max_length=2000)


class MemoryVersionResponse(BaseModel):
    outcome_id: UUID
    memory_version: int
    is_current: bool
    review_status: Literal["approved", "superseded"]
    snapshot: dict[str, Any]
    source_investigation_run_id: UUID | None
    source_correction_proposal_id: UUID | None
    actor_user_id: UUID | None
    change_reason: str
    created_at: datetime
    retention_status: str | None
    retention_error_code: str | None
    can_request_critique: bool = False
    can_submit_correction: bool = False
    can_review_correction: bool = False


class MemoryCorrectionProposalResponse(BaseModel):
    id: UUID
    organization_id: UUID
    project_id: UUID
    outcome_id: UUID
    base_version: int
    proposed_snapshot: dict[str, Any]
    change_set: dict[str, Any] = Field(default_factory=dict)
    change_reason: str
    critique_id: UUID | None
    submitted_by: UUID | None
    reviewed_by: UUID | None
    submitted_at: datetime
    decided_at: datetime | None
    decision_reason: str | None
    resulting_version: int | None
    status: Literal["pending_review", "approved", "rejected", "stale"]
    retention_status: str | None
    retention_error_code: str | None
    can_review_correction: bool = False
    model_config = ConfigDict(from_attributes=True)


class EffectivenessMetricTarget(BaseModel):
    metric_name: str = Field(min_length=1, max_length=200)
    value_field: Literal["asDouble", "asInt", "count", "sum"] = "asDouble"
    aggregation: Literal["mean", "min", "max", "last", "sum"] = "mean"
    operator: Literal["lte", "gte"]
    threshold: float
    unit: str | None = Field(default=None, max_length=100)
    minimum_samples: int = Field(default=3, ge=2, le=100000)
    max_gap_seconds: int = Field(default=300, ge=1, le=86400)
    attribute_filters: dict[str, str | int | float | bool] = Field(default_factory=dict)

    @field_validator("metric_name")
    @classmethod
    def metric_name_not_blank(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Metric name cannot be blank")
        return value

    @field_validator("threshold")
    @classmethod
    def target_threshold_is_finite(cls, value: float) -> float:
        if not isfinite(value):
            raise ValueError("Metric thresholds must be finite numbers")
        return value


class EffectivenessPlanCreate(BaseModel):
    baseline_start: datetime
    baseline_end: datetime
    observation_window_seconds: int = Field(ge=60, le=90 * 86400)
    metric_targets: list[EffectivenessMetricTarget] = Field(min_length=1, max_length=20)

    @field_validator("baseline_start", "baseline_end")
    @classmethod
    def plan_times_are_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Effectiveness plan timestamps must include a timezone")
        return value

    @model_validator(mode="after")
    def validate_baseline_interval(self) -> "EffectivenessPlanCreate":
        if self.baseline_start >= self.baseline_end:
            raise ValueError("Baseline interval must start before it ends")
        names = [item.metric_name for item in self.metric_targets]
        if len(names) != len(set(names)):
            raise ValueError("Metric names must be unique within a plan")
        return self


class RemediationAttemptCreate(BaseModel):
    incident_id: UUID
    component_id: UUID
    environment: str = Field(min_length=1, max_length=100)
    region: str | None = Field(default=None, max_length=100)
    investigation_run_id: UUID | None = None
    outcome_id: UUID | None = None
    plan: EffectivenessPlanCreate


class RemediationExecutionReportCreate(BaseModel):
    executor_label: str = Field(min_length=1, max_length=300)
    executor_user_id: UUID | None = None
    executed_at: datetime
    execution_result: Literal["succeeded", "failed", "rolled_back", "partial", "unknown"]
    details: str = Field(min_length=3, max_length=10000)
    evidence_ids: list[UUID] = Field(default_factory=list, max_length=100)

    @field_validator("executed_at")
    @classmethod
    def execution_time_is_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Execution timestamp must include a timezone")
        return value


class RemediationExecutionDecisionCreate(BaseModel):
    decision: Literal["confirmed", "disputed"]
    reason: str = Field(min_length=3, max_length=3000)
    evidence_ids: list[UUID] = Field(default_factory=list, max_length=100)


class IncidentRelationshipCreate(BaseModel):
    later_incident_id: UUID
    attempt_id: UUID
    proposed_type: Literal["exact_duplicate", "related_recurrence", "different_root_cause", "uncertain"]
    reason: str = Field(min_length=3, max_length=3000)
    evidence_ids: list[UUID] = Field(default_factory=list, max_length=100)


class IncidentRelationshipDecisionCreate(BaseModel):
    decision: Literal["confirmed_exact_recurrence", "confirmed_related_recurrence", "rejected"]
    reason: str = Field(min_length=3, max_length=3000)
    evidence_ids: list[UUID] = Field(default_factory=list, max_length=100)


class RemediationExecutionDecisionResponse(BaseModel):
    id: UUID
    decision_number: int
    decision: Literal["confirmed", "disputed"]
    reviewer_id: UUID | None
    reason: str
    evidence_ids: list[UUID]
    decided_at: datetime
    model_config = ConfigDict(from_attributes=True)


class RemediationExecutionReportResponse(BaseModel):
    id: UUID
    attempt_id: UUID
    report_number: int
    executor_label: str
    executor_user_id: UUID | None
    reported_by: UUID | None
    executed_at: datetime
    execution_result: str
    details: str
    evidence_ids: list[UUID]
    recorded_at: datetime
    confirmation_status: Literal["unreviewed", "confirmed", "disputed"]
    review_history: list[RemediationExecutionDecisionResponse] = Field(default_factory=list)


class RemediationAttemptResponse(BaseModel):
    id: UUID
    organization_id: UUID
    project_id: UUID
    remediation_id: UUID
    incident_id: UUID
    component_id: UUID
    investigation_run_id: UUID | None
    outcome_id: UUID | None
    environment: str
    region: str | None
    plan_snapshot: dict[str, Any]
    plan_created_by: UUID | None
    created_at: datetime
    status: Literal["not_reported", "attempt_reported", "execution_confirmed", "execution_disputed",
                    "execution_failed", "execution_rolled_back"]
    reports: list[RemediationExecutionReportResponse]
    can_review: bool = False
    model_config = ConfigDict(from_attributes=True)


class EffectivenessReviewResponse(BaseModel):
    id: UUID
    attempt_id: UUID
    report_id: UUID
    evaluation_number: int
    status: Literal["not_yet_evaluated", "effective", "ineffective", "failed", "recurred", "partially_effective", "inconclusive"]
    plan_snapshot: dict[str, Any]
    observation_window: dict[str, Any]
    baseline_measurements: dict[str, Any]
    post_measurements: dict[str, Any]
    coverage: dict[str, Any]
    evidence_ids: list[UUID]
    recurrence_relationship_ids: list[UUID]
    reasons: list[str]
    evaluated_by: UUID | None
    evaluated_at: datetime
    model_config = ConfigDict(from_attributes=True)


class IncidentRelationshipResponse(BaseModel):
    id: UUID
    organization_id: UUID
    project_id: UUID
    origin_incident_id: UUID
    later_incident_id: UUID
    attempt_id: UUID
    execution_report_id: UUID
    component_id: UUID
    environment: str
    region: str | None
    proposed_type: str
    reason: str
    matching_characteristics: dict[str, Any]
    evidence_ids: list[UUID]
    proposed_by: UUID | None
    created_at: datetime
    status: Literal["candidate", "confirmed_exact_recurrence", "confirmed_related_recurrence", "rejected"]
    reviewer_id: UUID | None = None
    review_reason: str | None = None
    decision_history: list["IncidentRelationshipDecisionResponse"] = Field(default_factory=list)
    can_review: bool = False
    model_config = ConfigDict(from_attributes=True)


class IncidentRelationshipDecisionResponse(BaseModel):
    id: UUID
    decision_number: int
    decision: Literal["confirmed_exact_recurrence", "confirmed_related_recurrence", "rejected"]
    reviewer_id: UUID | None
    reason: str
    evidence_ids: list[UUID]
    decided_at: datetime
    model_config = ConfigDict(from_attributes=True)


class MemoryRecallRequest(BaseModel):
    project_id: UUID
    query: str = Field(min_length=1, max_length=1000)


class MemoryRecallEntry(BaseModel):
    id: UUID
    document_id: str
    retrieval_source: Literal["hindsight", "postgresql"]
    organization_id: UUID
    project_id: UUID
    incident_id: UUID
    sharing_scope: Literal["project", "organization"]
    memory_version: int
    confirmed_at: datetime | None
    source_investigation_run_id: UUID | None
    architecture_context: dict[str, Any]
    text: str
    trust_classification: Literal["confirmed_production_incident_outcome"]
    advisory_only: Literal[True]


class MemoryRecallResponse(BaseModel):
    status: Literal[
        "hindsight_connected", "hindsight_connected_empty",
        "hindsight_connected_postgresql_fallback", "mixed_sources",
        "hindsight_unavailable", "hindsight_unavailable_postgresql_fallback",
        "postgresql_only", "not_configured_empty", "simulation_isolated",
    ]
    memories: list[MemoryRecallEntry]


class ComponentCreate(BaseModel):
    project_id: UUID
    external_id: str = Field(min_length=1, max_length=200)
    name: str = Field(min_length=1, max_length=200)
    kind: str = Field(min_length=1, max_length=80)
    environment: str = Field(default="production", max_length=100)
    region: str | None = Field(default=None, max_length=100)
    attributes: dict[str, Any] = Field(default_factory=dict)


class ComponentResponse(ComponentCreate):
    id: UUID
    organization_id: UUID
    model_config = ConfigDict(from_attributes=True)


class EvidenceCreate(BaseModel):
    incident_id: UUID | None = None
    component_id: UUID | None = None
    provider: str = Field(min_length=1, max_length=100)
    source_ref: str = Field(min_length=1, max_length=500)
    evidence_type: str = Field(min_length=1, max_length=100)
    payload: dict[str, Any]
    observed_at: datetime
    environment: str | None = Field(default=None, max_length=100)
    region: str | None = Field(default=None, max_length=100)
    # Client-submitted records are never allowed to self-assert authority.
    authority: Literal["unverified", "synthetic"] = "unverified"
    content_hash: str | None = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")

    @field_validator("observed_at")
    @classmethod
    def observed_at_must_include_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("observed_at must include a timezone")
        return value


class EvidenceResponse(BaseModel):
    id: UUID
    organization_id: UUID
    incident_id: UUID | None
    component_id: UUID | None
    provider: str
    source_ref: str
    evidence_type: str
    payload: dict[str, Any]
    observed_at: datetime
    recorded_at: datetime
    verified_at: datetime | None
    authority: str
    source_kind: str
    environment: str | None
    region: str | None
    source_metadata: dict[str, Any]
    confidence: float | None
    content_hash: str | None
    model_config = ConfigDict(from_attributes=True)


ArchitectureEventKind = Literal[
    "attribute_set", "attribute_removed", "dependency_added", "dependency_removed", "identity_changed"
]


class ArchitectureEventCreate(BaseModel):
    project_id: UUID
    component_id: UUID
    environment: str = Field(min_length=1, max_length=100)
    region: str | None = Field(default=None, max_length=100)
    event_kind: ArchitectureEventKind
    valid_from: datetime
    evidence_id: UUID
    attribute_path: str | None = Field(default=None, max_length=300)
    value: Any = None
    related_component_id: UUID | None = None
    identity_value: str | None = Field(default=None, max_length=300)
    supersedes_event_id: UUID | None = None
    note: str | None = Field(default=None, max_length=2000)

    @field_validator("valid_from")
    @classmethod
    def valid_from_must_include_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("valid_from must include a timezone")
        return value

    @model_validator(mode="after")
    def validate_event_shape(self) -> "ArchitectureEventCreate":
        if self.event_kind in {"attribute_set", "attribute_removed"}:
            if not self.attribute_path:
                raise ValueError("Attribute events require attribute_path")
            if self.event_kind == "attribute_set" and self.value is None:
                raise ValueError("attribute_set requires a non-null value")
        if self.event_kind in {"dependency_added", "dependency_removed"} and not self.related_component_id:
            raise ValueError("Dependency events require related_component_id")
        if self.event_kind == "identity_changed" and not self.identity_value:
            raise ValueError("identity_changed requires identity_value")
        return self


class ArchitectureEventResponse(BaseModel):
    id: UUID
    organization_id: UUID
    project_id: UUID
    component_id: UUID
    environment: str
    region: str | None
    event_kind: str
    attribute_path: str | None
    value: Any
    related_component_id: UUID | None
    identity_value: str | None
    valid_from: datetime
    recorded_at: datetime
    sequence_no: int
    supersedes_event_id: UUID | None
    evidence_id: UUID
    note: str | None
    model_config = ConfigDict(from_attributes=True)


class ArchitectureStateResponse(BaseModel):
    component_id: UUID
    environment: str
    region: str | None
    valid_time: datetime
    known_at: datetime
    attributes: dict[str, Any]
    dependencies: list[UUID]
    identity: Any | None
    conflicts: dict[str, list[UUID]]
    event_ids: list[UUID]


class RemediationCreate(BaseModel):
    project_id: UUID
    title: str = Field(min_length=1, max_length=300)
    strategy: str = Field(min_length=1, max_length=20000)
    root_cause_confidence: float | None = Field(default=None, ge=0, le=1)
    historical_success_rate: float | None = Field(default=None, ge=0, le=1)


class RemediationResponse(BaseModel):
    id: UUID
    organization_id: UUID
    project_id: UUID
    title: str
    strategy: str
    root_cause_confidence: float | None
    historical_success_rate: float | None
    created_at: datetime
    model_config = ConfigDict(from_attributes=True)


class AssumptionCreate(BaseModel):
    component_id: UUID
    environment: str = Field(min_length=1, max_length=100)
    region: str | None = Field(default=None, max_length=100)
    precondition_key: str = Field(min_length=1, max_length=100)
    origin: Literal["explicit", "implicit"]
    predicate_target: Literal["attribute", "dependency"]
    attribute_path: str | None = Field(default=None, max_length=300)
    related_component_id: UUID | None = None
    operator: Literal["equals", "not_equals", "in", "exists", "absent"]
    expected: Any = None
    freshness_ttl_seconds: int = Field(gt=0, le=31_536_000)
    required: bool = True
    evidence_ids: list[UUID] = Field(default_factory=list, max_length=50)
    incident_ids: list[UUID] = Field(default_factory=list, max_length=50)

    @model_validator(mode="after")
    def validate_predicate(self) -> "AssumptionCreate":
        if not self.evidence_ids and not self.incident_ids:
            raise ValueError("At least one source evidence or source incident is required")
        if self.operator in {"exists", "absent"} and self.expected is not None:
            raise ValueError("exists and absent predicates do not accept expected values")
        if self.operator == "in" and (not isinstance(self.expected, list) or not self.expected):
            raise ValueError("in predicates require a non-empty list")
        if self.predicate_target == "attribute":
            if not self.attribute_path or self.related_component_id:
                raise ValueError("Attribute predicates require attribute_path and no related component")
            if re.fullmatch(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*", self.attribute_path) is None:
                raise ValueError("attribute_path must be a dotted identifier path")
            if self.operator in {"equals", "not_equals"} and not isinstance(
                self.expected, (str, int, float, bool)
            ):
                raise ValueError("equals and not_equals require a JSON scalar expected value")
            if self.operator == "in" and any(
                not isinstance(value, (str, int, float, bool)) for value in self.expected
            ):
                raise ValueError("in predicates accept only JSON scalar values")
        else:
            if not self.related_component_id or self.attribute_path:
                raise ValueError("Dependency predicates require related_component_id and no attribute_path")
            if self.operator not in {"exists", "absent"}:
                raise ValueError("Dependency predicates support exists and absent")
        return self


class AssumptionResponse(BaseModel):
    id: UUID
    organization_id: UUID
    project_id: UUID
    remediation_id: UUID
    component_id: UUID
    environment: str
    region: str | None
    precondition_key: str
    origin: str
    lifecycle_status: str
    predicate_target: str
    attribute_path: str | None
    related_component_id: UUID | None
    operator: str
    expected: Any
    freshness_ttl_seconds: int
    required: bool
    created_at: datetime
    sources: list[dict[str, Any]] = Field(default_factory=list)
    model_config = ConfigDict(from_attributes=True)


class AssumptionLifecycleResponse(BaseModel):
    id: UUID
    from_status: str | None
    to_status: str
    actor_user_id: UUID | None
    reason: str
    recorded_at: datetime
    model_config = ConfigDict(from_attributes=True)


class AssumptionTransitionRequest(BaseModel):
    to_status: Literal["evidence_linked", "corroborated", "accepted", "rejected"]
    reason: str = Field(min_length=1, max_length=2000)


class VerificationRequest(BaseModel):
    remediation_id: UUID
    component_id: UUID
    environment: str = Field(min_length=1, max_length=100)
    region: str | None = Field(default=None, max_length=100)
    incident_id: UUID | None = None
    valid_time: datetime | None = None
    known_at: datetime | None = None

    @field_validator("valid_time", "known_at")
    @classmethod
    def temporal_args_are_aware(cls, value: datetime | None) -> datetime | None:
        if value is not None and (value.tzinfo is None or value.utcoffset() is None):
            raise ValueError("Temporal query values must include a timezone")
        return value


class VerificationResponse(BaseModel):
    id: UUID
    actor_user_id: UUID | None
    verdict: Literal["APPLICABLE", "CONTRADICTED", "REQUIRES_REVALIDATION"]
    remediation_id: UUID
    component_id: UUID
    environment: str
    region: str | None
    evaluated_at: datetime
    policy_version: str
    explanation: dict[str, Any]


class InvestigationCreate(BaseModel):
    component_id: UUID
    environment: str = Field(min_length=1, max_length=100)
    region: str | None = Field(default=None, max_length=100)
    query: str = Field(default="", max_length=300)


class SimulationInvestigationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scenario_key: str = Field(min_length=1, max_length=100)


class SimulationScenarioResponse(BaseModel):
    scenario_key: str
    title: str
    project_id: UUID


class InvestigationResponse(BaseModel):
    id: UUID
    project_id: UUID
    incident_id: UUID
    component_id: UUID
    status: str
    report: dict[str, Any]
    created_at: datetime
