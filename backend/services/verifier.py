"""Deterministic applicability verifier. No model-generated decision path exists here."""

from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.models import (
    ArchitectureEvent,
    AssumptionLifecycleEvent,
    Component,
    EvidenceRecord,
    Incident,
    OperationalAssumption,
    Remediation,
    User,
    VerificationResult,
)
from backend.services.architecture import REMOVED, ArchitectureScope, state_at
from backend.services.evidence import is_trusted_provider_evidence

POLICY_VERSION = "arbiter-1.0"
VERDICTS = {"APPLICABLE", "CONTRADICTED", "REQUIRES_REVALIDATION"}


def _path_value(payload: dict[str, Any], path: str) -> tuple[bool, Any]:
    attributes = payload.get("attributes", payload)
    if path in attributes:
        return True, attributes[path]
    value: Any = attributes
    for part in path.split("."):
        if not isinstance(value, dict) or part not in value:
            return False, None
        value = value[part]
    return True, value


def _evidence_freshness(
    evidence: EvidenceRecord, *, scope: ArchitectureScope,
    known_at: datetime, evaluated_at: datetime, ttl_seconds: int,
) -> tuple[str | None, str | None]:
    if evidence.environment != scope.environment or evidence.region != scope.region:
        return "unknown", "evidence_scope_mismatch"
    if evidence.recorded_at > known_at or evidence.observed_at > evaluated_at:
        return "unknown", "evidence_not_yet_known"
    if not is_trusted_provider_evidence(evidence, known_at=known_at):
        return "unknown", "evidence_not_authoritative"
    if evaluated_at - evidence.observed_at > timedelta(seconds=ttl_seconds):
        return "stale", "evidence_expired"
    return None, None


def _expected_condition(operator: str, expected: Any, actual: Any, exists: bool) -> bool:
    if operator == "exists":
        return exists
    if operator == "absent":
        return not exists
    if not exists:
        return False
    if operator == "equals":
        return actual == expected
    if operator == "not_equals":
        return actual != expected
    if operator == "in":
        return actual in expected
    raise ValueError(f"Unsupported predicate operator: {operator}")


def _evaluate_one(
    db: Session,
    assumption: OperationalAssumption,
    *,
    scope: ArchitectureScope,
    evaluated_at: datetime,
    valid_time: datetime,
    known_at: datetime,
) -> dict[str, Any]:
    lifecycle_status = db.scalar(select(AssumptionLifecycleEvent.to_status).where(
        AssumptionLifecycleEvent.assumption_id == assumption.id,
        AssumptionLifecycleEvent.organization_id == assumption.organization_id,
        AssumptionLifecycleEvent.recorded_at <= known_at,
    ).order_by(AssumptionLifecycleEvent.recorded_at.desc(),
               AssumptionLifecycleEvent.id.desc()).limit(1))
    result: dict[str, Any] = {
        "assumption_id": str(assumption.id),
        "key": assumption.precondition_key,
        "origin": assumption.origin,
        "lifecycle_status": lifecycle_status,
        "required": assumption.required,
        "subject": {"component_id": str(assumption.component_id),
                    "environment": assumption.environment, "region": assumption.region},
        "predicate": {"target": assumption.predicate_target,
                      "path": assumption.attribute_path,
                      "related_component_id": str(assumption.related_component_id) if assumption.related_component_id else None,
                      "operator": assumption.operator, "expected": assumption.expected},
        "state": "ignored",
        "reason": None,
        "evidence_refs": [],
        "architecture_event_refs": [],
    }
    if assumption.created_at > known_at or lifecycle_status is None:
        result.update(state="unknown", reason="assumption_not_yet_known")
        return result
    if not assumption.required or lifecycle_status == "rejected":
        result["reason"] = "not_a_required_accepted_precondition"
        return result
    if lifecycle_status != "accepted":
        result.update(state="unknown", reason="assumption_not_accepted")
        return result
    if assumption.origin == "implicit":
        corroborated = db.scalar(select(AssumptionLifecycleEvent.id).where(
            AssumptionLifecycleEvent.assumption_id == assumption.id,
            AssumptionLifecycleEvent.to_status == "corroborated",
            AssumptionLifecycleEvent.recorded_at <= known_at,
        ))
        if corroborated is None:
            result.update(state="unknown", reason="implicit_assumption_not_corroborated")
            return result
    if assumption.environment != scope.environment or assumption.region != scope.region:
        result.update(state="unknown", reason="precondition_scope_mismatch")
        return result

    state = state_at(db, organization_id=assumption.organization_id,
                     component_id=assumption.component_id, scope=scope,
                     valid_time=valid_time, known_at=known_at)
    if assumption.predicate_target == "attribute":
        key = f"attribute:{assumption.attribute_path}"
        if key in state.conflicts:
            conflict_ids = state.conflicts[key]
            result["architecture_event_refs"] = [str(event_id) for event_id in conflict_ids]
            result["evidence_refs"] = [str(evidence_id) for evidence_id in db.scalars(
                select(ArchitectureEvent.evidence_id).where(
                    ArchitectureEvent.id.in_(conflict_ids),
                    ArchitectureEvent.organization_id == assumption.organization_id,
                )
            )]
            result.update(state="conflict", reason="conflicting_architecture_events")
            return result
        assertion = state.attributes.get(assumption.attribute_path or "")
        exists = assertion is not None and assertion.value != REMOVED
        actual = assertion.value if exists and assertion else None
    else:
        key = f"dependency:{assumption.related_component_id}"
        if key in state.conflicts:
            conflict_ids = state.conflicts[key]
            result["architecture_event_refs"] = [str(event_id) for event_id in conflict_ids]
            result["evidence_refs"] = [str(evidence_id) for evidence_id in db.scalars(
                select(ArchitectureEvent.evidence_id).where(
                    ArchitectureEvent.id.in_(conflict_ids),
                    ArchitectureEvent.organization_id == assumption.organization_id,
                )
            )]
            result.update(state="conflict", reason="conflicting_architecture_events")
            return result
        assertion = state.dependencies.get(assumption.related_component_id)
        exists = assertion is not None and assertion.value is True
        actual = exists

    if assertion is None:
        result.update(state="unknown", reason="architecture_evidence_missing")
        return result
    result["architecture_event_refs"] = [str(assertion.event_id)]
    result["evidence_refs"] = [str(assertion.evidence_id)]
    evidence = db.scalar(select(EvidenceRecord).where(
        EvidenceRecord.id == assertion.evidence_id,
        EvidenceRecord.organization_id == assumption.organization_id,
    ))
    if evidence is None:
        result.update(state="unknown", reason="evidence_reference_missing")
        return result
    trust_state, reason = _evidence_freshness(
        evidence, scope=scope, known_at=known_at, evaluated_at=evaluated_at,
        ttl_seconds=assumption.freshness_ttl_seconds,
    )
    if trust_state:
        result.update(state=trust_state, reason=reason)
        return result
    if assumption.predicate_target == "attribute":
        if assertion.value == REMOVED:
            payload_confirms = assumption.attribute_path in evidence.payload.get("removed_attributes", [])
        else:
            found, evidence_value = _path_value(evidence.payload, assumption.attribute_path or "")
            payload_confirms = found and evidence_value == assertion.value
        if not payload_confirms:
            result.update(state="unknown", reason="evidence_payload_does_not_match_architecture_event")
            return result
    else:
        dependencies = evidence.payload.get("dependencies", [])
        target = str(assumption.related_component_id)
        payload_confirms = (target in [str(item) for item in dependencies]) == exists
        if not payload_confirms:
            result.update(state="unknown", reason="evidence_payload_does_not_match_architecture_event")
            return result

    satisfied = _expected_condition(assumption.operator, assumption.expected, actual, exists)
    result.update(
        state="satisfied" if satisfied else "violated",
        reason="authoritative_precondition_satisfied" if satisfied else "authoritative_precondition_violated",
        actual=actual,
        evidence_source={"provider": evidence.provider, "source_ref": evidence.source_ref,
                         "observed_at": evidence.observed_at.isoformat(),
                         "recorded_at": evidence.recorded_at.isoformat(),
                         "verified_at": evidence.verified_at.isoformat()},
    )
    return result


def verify_remediation(
    db: Session,
    *,
    organization_id: UUID,
    actor: User,
    remediation_id: UUID,
    component_id: UUID,
    environment: str,
    region: str | None,
    incident_id: UUID | None = None,
    valid_time: datetime | None = None,
    known_at: datetime | None = None,
    evaluated_at: datetime | None = None,
) -> VerificationResult:
    evaluated = evaluated_at or db.scalar(select(func.clock_timestamp())) or datetime.now(timezone.utc)
    valid = valid_time or evaluated
    known = known_at or evaluated
    if any(value.tzinfo is None for value in (evaluated, valid, known)):
        raise HTTPException(status_code=422, detail="Verification timestamps must be timezone-aware")
    if known > evaluated or valid > evaluated:
        raise HTTPException(status_code=422, detail="Verification cannot use future knowledge or valid time")
    remediation = db.scalar(select(Remediation).where(
        Remediation.id == remediation_id, Remediation.organization_id == organization_id
    ))
    component = db.scalar(select(Component).where(
        Component.id == component_id, Component.organization_id == organization_id
    ))
    if remediation is None or component is None or remediation.project_id != component.project_id:
        raise HTTPException(status_code=404, detail="Remediation or component not found")
    if incident_id and db.scalar(select(Incident.id).where(
        Incident.id == incident_id, Incident.organization_id == organization_id,
        Incident.project_id == remediation.project_id,
    )) is None:
        raise HTTPException(status_code=404, detail="Incident not found")

    remediation_known = remediation.created_at <= known
    assumptions = list(db.scalars(select(OperationalAssumption).where(
        OperationalAssumption.organization_id == organization_id,
        OperationalAssumption.remediation_id == remediation_id,
        OperationalAssumption.component_id == component_id,
        OperationalAssumption.created_at <= known,
    ).order_by(OperationalAssumption.created_at, OperationalAssumption.id))) if remediation_known else []
    scope = ArchitectureScope(environment=environment, region=region)
    evaluated_rows = [_evaluate_one(db, item, scope=scope, evaluated_at=evaluated,
                                    valid_time=valid, known_at=known) for item in assumptions]
    active = [row for row in evaluated_rows if row["required"] and row["state"] != "ignored"]
    satisfied = [row for row in active if row["state"] == "satisfied"]
    violated = [row for row in active if row["state"] == "violated"]
    stale = [row for row in active if row["state"] == "stale"]
    unknown = [row for row in active if row["state"] in {"unknown", "conflict"}]
    if violated:
        verdict = "CONTRADICTED"
    elif not remediation_known or not active or unknown or stale or len(satisfied) != len(active):
        verdict = "REQUIRES_REVALIDATION"
    else:
        verdict = "APPLICABLE"
    explanation = {
        "verdict": verdict,
        "evaluated_preconditions": evaluated_rows,
        "satisfied_conditions": [row["assumption_id"] for row in satisfied],
        "violated_conditions": [row["assumption_id"] for row in violated],
        "unknown_conditions": (
            [row["assumption_id"] for row in unknown]
            + (["remediation"] if not remediation_known else [])
            + (["no_accepted_required_preconditions"] if remediation_known and not active else [])
        ),
        "stale_evidence": [row["assumption_id"] for row in stale],
        "scope": {"component_id": str(component_id), "environment": environment, "region": region},
        "valid_time": valid.isoformat(),
        "known_at": known.isoformat(),
        "evaluated_at": evaluated.isoformat(),
        "policy_version": POLICY_VERSION,
        "decision_reason": (
            "fresh_authoritative_violation" if violated else
            "remediation_not_known_at_cutoff" if not remediation_known else
            "no_accepted_required_preconditions" if not active else
            "required_conditions_need_revalidation" if unknown or stale or len(satisfied) != len(active) else
            "all_accepted_required_conditions_satisfied"
        ),
        "root_cause_confidence": remediation.root_cause_confidence if remediation_known else None,
        "historical_success_rate": remediation.historical_success_rate if remediation_known else None,
        "applicability_is_not_a_resolution_guarantee": True,
    }
    record = VerificationResult(
        organization_id=organization_id, remediation_id=remediation_id, component_id=component_id,
        incident_id=incident_id, actor_user_id=actor.id,
        environment=environment, region=region, verdict=verdict,
        explanation=explanation, policy_version=POLICY_VERSION, evaluated_at=evaluated,
    )
    if actor.organization_id != organization_id:
        raise HTTPException(status_code=403, detail="Tenant mismatch")
    db.add(record)
    db.flush()
    assert record.verdict in VERDICTS
    return record
