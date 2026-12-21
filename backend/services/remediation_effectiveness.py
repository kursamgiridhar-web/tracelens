"""Deterministic, trust-aware remediation effectiveness evaluation."""

from __future__ import annotations

from datetime import datetime, timedelta
from itertools import pairwise
from math import isfinite
from statistics import mean
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.models import (
    Alert,
    ArchitectureEvent,
    Component,
    EvidenceRecord,
    Incident,
    IncidentRelationship,
    IncidentRelationshipDecision,
    RemediationAttempt,
    RemediationExecutionDecision,
    RemediationExecutionReport,
)
from backend.services.evidence import is_trusted_provider_evidence

EFFECTIVENESS_STATUSES = {
    "not_yet_evaluated", "effective", "ineffective", "failed", "recurred",
    "partially_effective", "inconclusive",
}


def _aware(value: Any) -> datetime | None:
    if isinstance(value, datetime) and value.tzinfo is not None and value.utcoffset() is not None:
        return value
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return parsed if parsed.tzinfo is not None and parsed.utcoffset() is not None else None
        except ValueError:
            return None
    return None


def _point_value(point: dict[str, Any], value_field: str) -> float | None:
    value = point.get(value_field)
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if isfinite(number) else None


def _otlp_attribute_value(value: Any) -> Any:
    if not isinstance(value, dict):
        return value
    for key in ("stringValue", "boolValue", "intValue", "doubleValue"):
        if key not in value:
            continue
        raw = value[key]
        if key == "intValue":
            try:
                return int(raw)
            except (TypeError, ValueError):
                return None
        if key == "doubleValue":
            try:
                result = float(raw)
                return result if isfinite(result) else None
            except (TypeError, ValueError):
                return None
        return raw
    return None


def trusted_metric_samples(
    db: Session, *, organization_id: UUID, project_id: UUID, component: Component,
    start: datetime, end: datetime, targets: list[dict[str, Any]], known_at: datetime,
) -> dict[str, list[dict[str, Any]]]:
    """Extract only persisted trusted OTLP metric points within exact attempt scope."""
    empty = {target["metric_name"]: [] for target in targets}
    if component.organization_id != organization_id or component.project_id != project_id:
        return empty
    rows = list(db.scalars(select(EvidenceRecord).where(
        EvidenceRecord.organization_id == organization_id,
        EvidenceRecord.component_id == component.id,
        EvidenceRecord.provider == "otlp",
        EvidenceRecord.evidence_type == "telemetry.metrics",
        EvidenceRecord.environment == component.environment,
        EvidenceRecord.region.is_(None) if component.region is None
        else EvidenceRecord.region == component.region,
        EvidenceRecord.observed_at >= start,
        EvidenceRecord.observed_at <= end,
    ).order_by(EvidenceRecord.observed_at, EvidenceRecord.id)))
    output = empty
    for row in rows:
        if not is_trusted_provider_evidence(row, known_at=known_at):
            continue
        metadata = row.source_metadata if isinstance(row.source_metadata, dict) else {}
        if (metadata.get("signal") != "metrics"
                or not isinstance(metadata.get("source_identity"), str)
                or not metadata["source_identity"].startswith("otlp-project-credential:")):
            continue
        payload = row.payload if isinstance(row.payload, dict) else {}
        metric_name = payload.get("metric_name")
        target = next((item for item in targets if item["metric_name"] == metric_name), None)
        if target is None:
            continue
        data = payload.get("data")
        if not isinstance(data, dict):
            continue
        point = next((point for key in ("gauge", "sum", "histogram", "exponentialHistogram", "summary")
                      if isinstance(data.get(key), dict)
                      for point in data[key].get("dataPoints", [])[:1]
                      if isinstance(point, dict)), None)
        if point is None:
            continue
        attributes = point.get("attributes", [])
        point_attributes = {
            item.get("key"): _otlp_attribute_value(item.get("value"))
            for item in attributes if isinstance(item, dict) and isinstance(item.get("key"), str)
        } if isinstance(attributes, list) else {}
        if any(point_attributes.get(key) != value for key, value in target.get("attribute_filters", {}).items()):
            continue
        value = _point_value(point, target.get("value_field", "asDouble"))
        unit = data.get("unit")
        if value is None or (target.get("unit") and unit != target["unit"]):
            continue
        output[metric_name].append({
            "value": value, "unit": unit, "observed_at": row.observed_at,
            "evidence_id": row.id, "source_identity": metadata["source_identity"],
        })
    return output


def _aggregate_window(
    samples: list[dict[str, Any]], *, start: datetime, end: datetime,
    target: dict[str, Any],
) -> dict[str, Any]:
    ordered = sorted((item for item in samples if start <= item["observed_at"] <= end),
                     key=lambda item: item["observed_at"])
    values = [item["value"] for item in ordered]
    sample_times = [item["observed_at"] for item in ordered]
    gap = timedelta(seconds=target["max_gap_seconds"])
    coverage = bool(
        len(ordered) >= target["minimum_samples"]
        and sample_times
        and sample_times[0] - start <= gap
        and end - sample_times[-1] <= gap
        and all(right - left <= gap for left, right in pairwise(sample_times))
    )
    aggregation = target["aggregation"]
    value = None
    if values:
        value = {
            "mean": lambda: mean(values), "min": lambda: min(values),
            "max": lambda: max(values), "last": lambda: values[-1],
            "sum": lambda: sum(values),
        }[aggregation]()
    identities = sorted({str(item["source_identity"]) for item in ordered if item.get("source_identity")})
    units = sorted({str(item["unit"]) for item in ordered if item.get("unit") is not None})
    return {
        "value": value, "unit": units[0] if len(units) == 1 else None,
        "sample_count": len(ordered), "covered": coverage,
        "source_identities": identities,
        "evidence_ids": [str(item["evidence_id"]) for item in ordered],
        "first_observed_at": sample_times[0].isoformat() if sample_times else None,
        "last_observed_at": sample_times[-1].isoformat() if sample_times else None,
        "internal_unit_conflict": len(units) > 1,
    }


def metric_windows(
    plan: dict[str, Any], samples: dict[str, list[dict[str, Any]]], *,
    executed_at: datetime, evaluated_at: datetime,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    baseline_start = _aware(plan.get("baseline_start"))
    baseline_end = _aware(plan.get("baseline_end"))
    if baseline_start is None or baseline_end is None:
        return {}, {}, {"baseline_interval_valid": False, "post_interval_valid": False}
    observation_end = executed_at + timedelta(seconds=int(plan["observation_window_seconds"]))
    post_end = min(evaluated_at, observation_end)
    baseline, post = {}, {}
    for target in plan.get("metric_targets", []):
        name = target["metric_name"]
        values = samples.get(name, [])
        baseline[name] = _aggregate_window(values, start=baseline_start, end=baseline_end, target=target)
        post[name] = _aggregate_window(values, start=executed_at, end=post_end, target=target)
    return baseline, post, {
        "baseline_interval_valid": baseline_start < baseline_end <= executed_at,
        "post_interval_complete": evaluated_at >= observation_end,
        "observation_start": executed_at.isoformat(),
        "observation_end": observation_end.isoformat(),
        "observed_through": evaluated_at.isoformat(),
    }


def evaluate_effectiveness(
    *, plan: dict[str, Any], plan_created_at: datetime, report: dict[str, Any] | None,
    execution_confirmed: bool, baseline: dict[str, Any], post: dict[str, Any],
    coverage: dict[str, Any], recurrence_confirmed: bool, confounders: list[str],
    evaluated_at: datetime,
) -> dict[str, Any]:
    """Pure deterministic policy; text, confidence and verifier verdict are ignored."""
    reasons: list[str] = []
    if report is None:
        return {"status": "not_yet_evaluated", "reasons": ["execution_not_reported"]}
    executed_at = _aware(report.get("executed_at"))
    if executed_at is None:
        return {"status": "inconclusive", "reasons": ["execution_timestamp_invalid"]}
    result = report.get("execution_result")
    if execution_confirmed and result in {"failed", "rolled_back"}:
        return {"status": "failed", "reasons": [f"confirmed_execution_{result}"]}
    if not execution_confirmed:
        return {"status": "inconclusive", "reasons": ["execution_report_not_independently_confirmed"]}
    if recurrence_confirmed:
        return {"status": "recurred", "reasons": ["human_confirmed_qualifying_recurrence"]}
    if plan_created_at >= executed_at:
        return {"status": "inconclusive", "reasons": ["plan_was_not_predeclared_before_execution"]}
    try:
        observation_end = executed_at + timedelta(seconds=int(plan["observation_window_seconds"]))
    except (KeyError, TypeError, ValueError):
        return {"status": "inconclusive", "reasons": ["observation_window_invalid"]}
    if evaluated_at < observation_end:
        return {"status": "not_yet_evaluated", "reasons": ["observation_window_still_open"]}
    if not coverage.get("baseline_interval_valid"):
        reasons.append("baseline_interval_invalid_or_after_execution")
    if not coverage.get("post_interval_complete"):
        reasons.append("observation_window_not_fully_observed")
    if not coverage.get("incident_alert_coverage_complete"):
        reasons.append("incident_alert_observation_coverage_unavailable")
    reasons.extend(confounders)
    if reasons:
        return {"status": "inconclusive", "reasons": reasons}
    if not plan.get("metric_targets"):
        return {"status": "inconclusive", "reasons": ["no_predeclared_metric_targets"]}

    improvements, failures = 0, 0
    for target in plan.get("metric_targets", []):
        name = target["metric_name"]
        before, after = baseline.get(name), post.get(name)
        if (not isinstance(before, dict) or not isinstance(after, dict)
                or not before.get("covered") or not after.get("covered")
                or before.get("value") is None or after.get("value") is None
                or before.get("internal_unit_conflict") or after.get("internal_unit_conflict")
                or not before.get("source_identities")
                or before.get("source_identities") != after.get("source_identities")
                or before.get("unit") != after.get("unit")
                or (target.get("unit") and before.get("unit") != target["unit"])):
            return {"status": "inconclusive", "reasons": [f"metric_{name}_missing_untrusted_or_incomparable"]}
        target_met = (after["value"] <= target["threshold"] if target["operator"] == "lte"
                      else after["value"] >= target["threshold"])
        baseline_was_outside = (before["value"] > target["threshold"] if target["operator"] == "lte"
                                else before["value"] < target["threshold"])
        if target_met and baseline_was_outside:
            improvements += 1
        elif not target_met:
            failures += 1
        else:
            reasons.append(f"metric_{name}_already_met_target_before_execution")
    if reasons:
        return {"status": "inconclusive", "reasons": reasons}
    if improvements == len(plan.get("metric_targets", [])):
        return {"status": "effective", "reasons": ["all_predeclared_metrics_improved_and_met_targets"]}
    if improvements and failures:
        return {"status": "partially_effective", "reasons": ["predeclared_metrics_show_mixed_results"]}
    if failures:
        return {"status": "ineffective", "reasons": ["one_or_more_required_metric_targets_unmet"]}
    return {"status": "inconclusive", "reasons": ["no_demonstrable_improvement"]}


def latest_report_and_decision(db: Session, attempt: RemediationAttempt) -> tuple[RemediationExecutionReport | None, bool, str]:
    report = db.scalar(select(RemediationExecutionReport).where(
        RemediationExecutionReport.attempt_id == attempt.id,
        RemediationExecutionReport.organization_id == attempt.organization_id,
        RemediationExecutionReport.project_id == attempt.project_id,
    ).order_by(RemediationExecutionReport.report_number.desc()).limit(1))
    if report is None:
        return None, False, "not_reported"
    decision = db.scalar(select(RemediationExecutionDecision).where(
        RemediationExecutionDecision.report_id == report.id,
    ).order_by(RemediationExecutionDecision.decision_number.desc()).limit(1))
    status = decision.decision if decision else "unreviewed"
    return report, status == "confirmed", status


def collect_evaluation(db: Session, attempt: RemediationAttempt, report: RemediationExecutionReport,
                       *, evaluated_at: datetime) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], list[UUID], list[str], bool]:
    component = db.get(Component, attempt.component_id)
    if (component is None or component.organization_id != attempt.organization_id
            or component.project_id != attempt.project_id or component.environment != attempt.environment
            or component.region != attempt.region):
        return {}, {}, {"incident_alert_coverage_complete": False}, [], ["component_scope_unknown"], False
    plan = attempt.plan_snapshot
    plan_start = _aware(plan.get("baseline_start"))
    plan_end = _aware(plan.get("baseline_end"))
    if plan_start is None or plan_end is None:
        return {}, {}, {"incident_alert_coverage_complete": False}, [], ["measurement_plan_interval_invalid"], False
    window_end = report.executed_at + timedelta(seconds=int(plan["observation_window_seconds"]))
    known_at = max(evaluated_at, report.executed_at)
    samples = trusted_metric_samples(
        db, organization_id=attempt.organization_id, project_id=attempt.project_id,
        component=component, start=plan_start, end=max(plan_end, window_end),
        targets=plan.get("metric_targets", []), known_at=known_at,
    )
    baseline, post, coverage = metric_windows(
        plan, samples, executed_at=report.executed_at, evaluated_at=evaluated_at,
    )
    # The current schema has no trusted heartbeat/coverage stream for incident
    # ingestion. Absence from the incidents table cannot prove no recurrence.
    coverage["incident_alert_coverage_complete"] = False
    relationships = list(db.execute(select(IncidentRelationship, IncidentRelationshipDecision).join(
        IncidentRelationshipDecision, IncidentRelationshipDecision.relationship_id == IncidentRelationship.id,
    ).where(
        IncidentRelationship.attempt_id == attempt.id,
        IncidentRelationship.execution_report_id == report.id,
        IncidentRelationship.organization_id == attempt.organization_id,
        IncidentRelationship.project_id == attempt.project_id,
    ).order_by(IncidentRelationshipDecision.decision_number.desc())))
    latest: dict[UUID, tuple[IncidentRelationship, IncidentRelationshipDecision]] = {}
    for relation, decision in relationships:
        latest.setdefault(relation.id, (relation, decision))
    recurred = False
    recurrence_ids = []
    reasons = []
    for relation, decision in latest.values():
        later = db.get(Incident, relation.later_incident_id)
        if (decision.decision in {"confirmed_exact_recurrence", "confirmed_related_recurrence"}
                and later is not None and later.occurred_at > report.executed_at):
            recurred = True
            recurrence_ids.append(relation.id)
    other_reports = db.scalars(select(RemediationExecutionReport).join(
        RemediationAttempt, RemediationAttempt.id == RemediationExecutionReport.attempt_id,
    ).where(
        RemediationAttempt.id != attempt.id,
        RemediationAttempt.organization_id == attempt.organization_id,
        RemediationAttempt.project_id == attempt.project_id,
        RemediationAttempt.component_id == attempt.component_id,
        RemediationAttempt.environment == attempt.environment,
        RemediationAttempt.region.is_(None) if attempt.region is None
        else RemediationAttempt.region == attempt.region,
        RemediationExecutionReport.executed_at > report.executed_at,
        RemediationExecutionReport.executed_at <= window_end,
    ).limit(10))
    if list(other_reports):
        reasons.append("another_scoped_remediation_attempt_occurred_during_observation_window")
    later_alert = db.scalar(select(Alert.id).where(
        Alert.organization_id == attempt.organization_id,
        Alert.project_id == attempt.project_id,
        Alert.component_id == attempt.component_id,
        Alert.received_at > report.executed_at,
        Alert.received_at <= window_end,
    ).limit(1))
    if later_alert:
        reasons.append("alert_observed_during_effectiveness_window")
    arch_change = db.scalar(select(ArchitectureEvent.id).where(
        ArchitectureEvent.organization_id == attempt.organization_id,
        ArchitectureEvent.project_id == attempt.project_id,
        ArchitectureEvent.component_id == attempt.component_id,
        ArchitectureEvent.environment == attempt.environment,
        ArchitectureEvent.region.is_(None) if attempt.region is None else ArchitectureEvent.region == attempt.region,
        ArchitectureEvent.valid_from > report.executed_at,
        ArchitectureEvent.valid_from <= window_end,
    ).limit(1))
    if arch_change:
        reasons.append("architecture_changed_during_observation_window")
    evidence_ids = []
    for period in (baseline, post):
        for metric in period.values():
            evidence_ids.extend(UUID(value) for value in metric.get("evidence_ids", []))
    return baseline, post, coverage, sorted(set(evidence_ids)), (["confirmed_recurrence"] if recurred else reasons), recurred
