"""Server-defined, read-only synthetic investigation scenarios."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session
from fastapi import HTTPException

from backend.models import Component, EvidenceRecord, Incident, Project, User
from backend.services.authorization import require_project_role


@dataclass(frozen=True)
class SimulationScenario:
    key: str
    title: str
    fixture_marker: str
    source_refs: tuple[str, ...]
    incident_title: str | None
    incident_description: str
    architecture_snapshot: dict[str, Any]
    evidence_fixtures: tuple[dict[str, Any], ...]


@dataclass(frozen=True)
class ResolvedSimulation:
    scenario: SimulationScenario
    organization_id: UUID
    project_id: UUID
    incident_id: UUID
    component_id: UUID
    occurred_at: Any


SCENARIOS: dict[str, SimulationScenario] = {
    "tl0037-controlled-adversarial": SimulationScenario(
        key="tl0037-controlled-adversarial",
        title="Pool reduction versus DNS delay",
        fixture_marker="TL0037-CONTROLLED-ADVERSARIAL",
        source_refs=(
            "fixture://TL0037-CONTROLLED-ADVERSARIAL/deploy-audit/01",
            "fixture://TL0037-CONTROLLED-ADVERSARIAL/pool-metrics/01",
            "fixture://TL0037-CONTROLLED-ADVERSARIAL/resolver-probe/01",
            "fixture://TL0037-CONTROLLED-ADVERSARIAL/trace-spans/01",
        ),
        incident_title=None,
        incident_description="Synthetic incident with competing pool-capacity and DNS-resolution explanations.",
        architecture_snapshot={
            "attributes": {"database.pool.max_size": 2},
            "dependencies": [], "conflicts": {},
        },
        evidence_fixtures=(
            {"key": "deploy-audit", "source_ref": "fixture://TL0037-CONTROLLED-ADVERSARIAL/deploy-audit/01",
             "provider": "synthetic-deploy-audit", "evidence_type": "configuration_change",
             "offset_minutes": -3, "payload": {"pool_max_before": 20, "pool_max_after": 2}},
            {"key": "pool-metrics", "source_ref": "fixture://TL0037-CONTROLLED-ADVERSARIAL/pool-metrics/01",
             "provider": "synthetic-pool-metrics", "evidence_type": "pool_metrics",
             "offset_minutes": 1, "payload": {"max_size": 2, "active": 2, "idle": 0,
                                                   "waiters": 3, "checkout_p95_ms": 210}},
            {"key": "resolver-probe", "source_ref": "fixture://TL0037-CONTROLLED-ADVERSARIAL/resolver-probe/01",
             "provider": "synthetic-resolver-monitor", "evidence_type": "dns_latency",
             "offset_minutes": 2, "payload": {"p99_ms": 1400, "baseline_p99_ms": 20}},
            {"key": "trace-spans", "source_ref": "fixture://TL0037-CONTROLLED-ADVERSARIAL/trace-spans/01",
             "provider": "synthetic-tracing", "evidence_type": "trace_timing",
             "offset_minutes": 3, "payload": {"delay_before_pool_checkout_percent": 68,
                                                   "checkout_p95_ms": 210}},
        ),
    ),
    "architecture-demo-migration": SimulationScenario(
        key="architecture-demo-migration",
        title="PgBouncer migration changes connection mode",
        fixture_marker="synthetic_demo_fixture",
        source_refs=("fixture://tracelens-demo/orders-api/pgbouncer-migration",),
        incident_title="Orders API connection pressure after pooler migration",
        incident_description="Synthetic incident for the canonical PgBouncer migration demo.",
        architecture_snapshot={
            "attributes": {"database.connection_mode": "pgbouncer_transaction"},
            "dependencies": ["PgBouncer"], "conflicts": {},
        },
        evidence_fixtures=(
            {"key": "pooler-migration", "source_ref": "fixture://tracelens-demo/orders-api/pgbouncer-migration",
             "provider": "synthetic-config-fixture", "evidence_type": "architecture_snapshot",
             "offset_minutes": -1, "payload": {"database.connection_mode": "pgbouncer_transaction",
                                                    "dependency": "PgBouncer"}},
        ),
    ),
}


def _is_fixture_row(row: EvidenceRecord, scenario: SimulationScenario) -> bool:
    metadata = row.source_metadata if isinstance(row.source_metadata, dict) else {}
    if metadata.get("provider_connected") is not False:
        return False
    if row.source_ref not in scenario.source_refs:
        return False
    if scenario.key == "tl0037-controlled-adversarial":
        return metadata.get("fixture_marker") == scenario.fixture_marker
    return metadata.get("classification") == scenario.fixture_marker


def is_simulation_project(db: Session, organization_id: UUID, project_id: UUID) -> bool:
    """Recognize projects anchored by trusted, server-seeded simulation fixtures."""
    project = db.scalar(select(Project).where(
        Project.id == project_id, Project.organization_id == organization_id,
    ))
    if project is None:
        return False
    rows = list(db.scalars(select(EvidenceRecord).where(
        EvidenceRecord.organization_id == organization_id,
        EvidenceRecord.source_ref.in_([
            source_ref for scenario in SCENARIOS.values() for source_ref in scenario.source_refs
        ]),
    )))
    for row in rows:
        scenario = next((candidate for candidate in SCENARIOS.values()
                         if row.source_ref in candidate.source_refs
                         and _is_fixture_row(row, candidate)), None)
        if scenario is None:
            continue
        component = db.get(Component, row.component_id) if row.component_id else None
        incident = db.get(Incident, row.incident_id) if row.incident_id else None
        if ((component and component.project_id == project_id)
                or (incident and incident.project_id == project_id)):
            return True
    return False


def resolve_simulation(db: Session, actor: User, key: str) -> ResolvedSimulation | None:
    scenario = SCENARIOS.get(key)
    if scenario is None:
        return None
    rows = list(db.scalars(select(EvidenceRecord).where(
        EvidenceRecord.organization_id == actor.organization_id,
        EvidenceRecord.source_ref.in_(scenario.source_refs),
    )))
    fixtures = [row for row in rows if _is_fixture_row(row, scenario)]
    if {row.source_ref for row in fixtures} != set(scenario.source_refs):
        return None

    candidates: dict[tuple[UUID, UUID, UUID], tuple[Incident, Component, Project]] = {}
    for row in fixtures:
        component = db.get(Component, row.component_id) if row.component_id else None
        if component is None or component.organization_id != actor.organization_id:
            continue
        incident = db.get(Incident, row.incident_id) if row.incident_id else None
        if incident is None and scenario.incident_title:
            incident = db.scalar(select(Incident).where(
                Incident.organization_id == actor.organization_id,
                Incident.project_id == component.project_id,
                Incident.title == scenario.incident_title,
            ))
        if (incident is None or incident.organization_id != actor.organization_id
                or incident.project_id != component.project_id):
            continue
        project = db.get(Project, incident.project_id)
        if project is None or project.organization_id != actor.organization_id:
            continue
        candidates[(project.id, incident.id, component.id)] = (incident, component, project)
    if len(candidates) != 1:
        return None

    (project_id, incident_id, component_id), (incident, component, _project) = next(iter(candidates.items()))
    if any(row.component_id != component_id for row in fixtures):
        return None
    if scenario.key == "tl0037-controlled-adversarial" and any(
        row.incident_id != incident_id for row in fixtures
    ):
        return None
    if not incident.occurred_at or incident.occurred_at.tzinfo is None:
        return None
    try:
        require_project_role(db, actor, project_id, "engineer")
    except HTTPException:
        return None
    return ResolvedSimulation(
        scenario=scenario, organization_id=actor.organization_id,
        project_id=project_id, incident_id=incident_id,
        component_id=component_id, occurred_at=incident.occurred_at,
    )


def available_simulations(db: Session, actor: User) -> list[dict[str, str]]:
    available = []
    for key, scenario in SCENARIOS.items():
        resolved = resolve_simulation(db, actor, key)
        if resolved:
            available.append({"scenario_key": key, "title": scenario.title,
                              "project_id": str(resolved.project_id)})
    return available


def build_simulation_evidence(resolved: ResolvedSimulation, *, environment: str,
                              region: str | None) -> list[dict[str, Any]]:
    result = []
    for fixture in resolved.scenario.evidence_fixtures:
        observed_at = resolved.occurred_at + timedelta(minutes=fixture["offset_minutes"])
        result.append({
            "id": f"sim:{resolved.scenario.key}:{fixture['key']}",
            "type": fixture["evidence_type"], "provider": fixture["provider"],
            "source_ref": fixture["source_ref"], "authority": "synthetic",
            "source_kind": "synthetic", "observed_at": observed_at.isoformat(),
            "verified_at": None, "verification_status": "not_provider_verified",
            "payload": fixture["payload"], "component_id": str(resolved.component_id),
            "incident_id": str(resolved.incident_id), "environment": environment, "region": region,
            "source_metadata": {"classification": "synthetic_simulation_fixture",
                                "fixture_marker": resolved.scenario.fixture_marker,
                                "scenario_key": resolved.scenario.key,
                                "simulation_only": True, "provider_connected": False},
            "data_classification": "synthetic",
        })
    return result
