from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

from backend.services.remediation_effectiveness import (
    _aggregate_window,
    evaluate_effectiveness,
    metric_windows,
    trusted_metric_samples,
)

UTC = timezone.utc
NOW = datetime(2026, 12, 21, 12, tzinfo=UTC)


def plan(targets=None):
    return {
        "baseline_start": (NOW - timedelta(hours=2)).isoformat(),
        "baseline_end": (NOW - timedelta(hours=1)).isoformat(),
        "observation_window_seconds": 1800,
        "metric_targets": targets if targets is not None else [{
            "metric_name": "errors", "aggregation": "mean", "operator": "lte", "threshold": 5,
            "minimum_samples": 2, "max_gap_seconds": 600, "value_field": "asDouble",
        }],
    }


def measurements(before=10.0, after=2.0, *, source="otlp-project-credential:one"):
    return (
        {"errors": {"value": before, "unit": "count", "covered": True,
                    "source_identities": [source], "internal_unit_conflict": False}},
        {"errors": {"value": after, "unit": "count", "covered": True,
                    "source_identities": [source], "internal_unit_conflict": False}},
    )


def eval_case(*, metric_plan=None, report=None, confirmed=True, baseline=None, post=None, coverage=None,
              recurrence=False, confounders=None, evaluated_at=NOW):
    before, after = measurements()
    return evaluate_effectiveness(
        plan=metric_plan if metric_plan is not None else plan(), plan_created_at=NOW - timedelta(hours=3),
        report=report if report is not None else {
            "executed_at": NOW - timedelta(hours=1), "execution_result": "succeeded",
        }, execution_confirmed=confirmed, baseline=baseline if baseline is not None else before,
        post=post if post is not None else after,
        coverage=coverage if coverage is not None else {
            "baseline_interval_valid": True, "post_interval_complete": True,
            "incident_alert_coverage_complete": True,
        }, recurrence_confirmed=recurrence, confounders=confounders or [], evaluated_at=evaluated_at,
    )["status"]


def test_no_report_and_unreviewed_execution_are_not_success():
    assert evaluate_effectiveness(
        plan=plan(), plan_created_at=NOW - timedelta(hours=3), report=None,
        execution_confirmed=False, baseline={}, post={}, coverage={}, recurrence_confirmed=False,
        confounders=[], evaluated_at=NOW,
    )["status"] == "not_yet_evaluated"
    assert eval_case(confirmed=False) == "inconclusive"


def test_failed_and_rolled_back_execution_are_separate_from_metrics():
    assert eval_case(report={"executed_at": NOW - timedelta(hours=1), "execution_result": "failed"}) == "failed"
    assert eval_case(report={"executed_at": NOW - timedelta(hours=1), "execution_result": "rolled_back"}) == "failed"


def test_plan_must_precede_execution_and_window_must_complete():
    assert evaluate_effectiveness(
        plan=plan(), plan_created_at=NOW, report={"executed_at": NOW, "execution_result": "succeeded"},
        execution_confirmed=True, baseline={}, post={}, coverage={}, recurrence_confirmed=False,
        confounders=[], evaluated_at=NOW + timedelta(days=2),
    )["status"] == "inconclusive"
    assert eval_case(evaluated_at=NOW - timedelta(minutes=50)) == "not_yet_evaluated"


def test_missing_incident_coverage_prevents_effective_or_ineffective_claim():
    before, after = measurements(after=10.0)
    assert eval_case(baseline=before, post=after, coverage={
        "baseline_interval_valid": True, "post_interval_complete": True,
        "incident_alert_coverage_complete": False,
    }) == "inconclusive"


def test_complete_comparable_measurements_drive_deterministic_statuses():
    assert eval_case() == "effective"
    before, after = measurements(after=10.0)
    assert eval_case(baseline=before, post=after) == "ineffective"
    two = plan([plan()["metric_targets"][0], {
        "metric_name": "latency", "aggregation": "mean", "operator": "lte", "threshold": 5,
    }])
    b = {"errors": measurements()[0]["errors"], "latency": measurements(before=10)[0]["errors"]}
    p = {"errors": measurements()[1]["errors"], "latency": measurements(after=10)[1]["errors"]}
    assert eval_case(metric_plan=two, baseline=b, post=p) == "partially_effective"


def test_incomparable_sources_already_met_targets_and_confounders_are_inconclusive():
    before, after = measurements()
    after["errors"]["source_identities"] = ["otlp-project-credential:other"]
    assert eval_case(baseline=before, post=after) == "inconclusive"
    before, after = measurements(before=2, after=1)
    assert eval_case(baseline=before, post=after) == "inconclusive"
    assert eval_case(confounders=["architecture_changed_during_observation_window"]) == "inconclusive"


def test_human_confirmed_later_recurrence_is_a_distinct_status():
    assert eval_case(recurrence=True) == "recurred"


def test_empty_plan_and_partial_window_never_claim_effective():
    assert eval_case(metric_plan=plan([])) == "inconclusive"
    raw = [
        {"value": 1.0, "unit": "count", "observed_at": NOW - timedelta(minutes=20),
         "source_identity": "otlp-project-credential:one", "evidence_id": uuid4()},
    ]
    summary = _aggregate_window(raw, start=NOW - timedelta(hours=1), end=NOW, target={
        "minimum_samples": 2, "max_gap_seconds": 300, "aggregation": "mean",
    })
    assert summary["covered"] is False
    assert summary["value"] == 1.0


def test_metric_windows_keep_baseline_and_post_intervals_separate():
    execution_time = NOW - timedelta(minutes=30)
    target = {"metric_name": "errors", "minimum_samples": 2, "max_gap_seconds": 1200, "aggregation": "mean"}
    samples = {"errors": [
        {"value": value, "unit": "count", "observed_at": stamp,
         "source_identity": "otlp-project-credential:one", "evidence_id": uuid4()}
        for stamp, value in [
            (NOW - timedelta(hours=2), 10.0), (NOW - timedelta(hours=1), 9.0),
            (execution_time, 3.0), (NOW - timedelta(minutes=15), 2.0),
        ]
    ]}
    before, after, coverage = metric_windows(plan([target]), samples, executed_at=execution_time, evaluated_at=NOW)
    assert before["errors"]["value"] == 9.5
    assert after["errors"]["value"] == 2.5
    assert coverage["post_interval_complete"] is True


def test_only_trusted_project_otlp_evidence_is_admitted_to_metric_samples():
    organization_id, project_id = uuid4(), uuid4()
    component = SimpleNamespace(id=uuid4(), organization_id=organization_id, project_id=project_id,
                                environment="production", region="west")
    valid = SimpleNamespace(
        id=uuid4(), organization_id=organization_id, component_id=component.id,
        provider="otlp", evidence_type="telemetry.metrics",
        environment="production", region="west", observed_at=NOW - timedelta(minutes=1),
        source_metadata={"provider_connected": True, "signal": "metrics",
                         "source_identity": "otlp-project-credential:production", "classification": "production"},
        authority="authoritative", source_kind="provider", verified_at=NOW, recorded_at=NOW - timedelta(seconds=30),
        payload={"metric_name": "errors", "data": {"unit": "count", "gauge": {"dataPoints": [
            {"asDouble": 2.0, "attributes": [], "timeUnixNano": "1"},
        ]}}},
    )
    synthetic = SimpleNamespace(**{**valid.__dict__, "source_metadata": {
        "provider_connected": False, "signal": "metrics", "source_identity": "otlp-project-credential:lab",
        "classification": "synthetic_lab_otlp",
    }, "authority": "synthetic", "source_kind": "synthetic"})
    db = Mock()
    db.scalars.return_value = [valid, synthetic]
    values = trusted_metric_samples(
        db, organization_id=valid.organization_id, project_id=project_id, component=component,
        start=NOW - timedelta(hours=1), end=NOW, targets=[{"metric_name": "errors", "unit": "count"}],
        known_at=NOW,
    )
    assert len(values["errors"]) == 1
    assert values["errors"][0]["source_identity"].endswith("production")
