"""Idempotently seed a clearly synthetic canonical PgBouncer migration demo."""

from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from backend.config import get_settings
from backend.database import SessionLocal
from backend.models import (
    Component,
    Incident,
    IncidentOutcome,
    Organization,
    Project,
    Remediation,
    User,
)
from backend.security import hash_password
from backend.services.architecture import ArchitectureScope, append_event
from backend.services.assumptions import create_assumption, transition_assumption
from backend.services.evidence import record_untrusted_evidence

UTC = timezone.utc
ORG_SLUG = "tracelens-demo"
REGION = "ap-south-1"
VALUES = {
    "database.connection_mode": "direct_postgres",
    "deployment.environment": "production",
    "database.cluster": "postgres-primary",
    "database.pool_config_version": "v1",
}


def seed() -> None:
    settings = get_settings()
    if settings.app_env == "production":
        raise SystemExit("Refusing to seed demo data in APP_ENV=production")
    password = os.environ.get("TRACE_LENS_DEMO_PASSWORD", "")
    if len(password) < 16:
        raise SystemExit("Set TRACE_LENS_DEMO_PASSWORD to a development-only password of at least 16 characters")
    with SessionLocal.begin() as db:
        org = db.scalar(select(Organization).where(Organization.slug == ORG_SLUG))
        if org:
            project = db.scalar(select(Project).where(Project.organization_id == org.id,
                                                     Project.slug == "architecture-demo"))
            if project:
                user = db.scalar(select(User).where(User.organization_id == org.id,
                                                    User.email == "sre@tracelens.demo"))
                if user is None:
                    raise SystemExit("Demo project exists without its seed user; no data changed.")
                user.password_hash = hash_password(password)
                print("Canonical TraceLens demo already exists; its development password was updated.")
                return
            raise SystemExit("Demo organization exists but is incomplete; seed aborted without changes.")

        org = Organization(name="TraceLens Architecture Demo", slug=ORG_SLUG)
        db.add(org)
        db.flush()
        user = User(organization_id=org.id, email="sre@tracelens.demo",
                    password_hash=hash_password(password), role="admin")
        project = Project(organization_id=org.id, name="Orders Platform", slug="architecture-demo")
        db.add_all([user, project])
        db.flush()
        services = {}
        for external_id, name, kind in (
            ("svc:orders-api", "orders-api", "service"),
            ("svc:legacy-worker", "legacy-worker", "worker"),
            ("db:postgres-primary", "postgres-primary", "database"),
            ("proxy:pgbouncer", "PgBouncer", "connection-pooler"),
        ):
            component = Component(organization_id=org.id, project_id=project.id,
                                  external_id=external_id, name=name, kind=kind,
                                  environment="production", region=REGION)
            db.add(component)
            services[name] = component
        db.flush()

        old = Incident(organization_id=org.id, project_id=project.id,
                       title="Historical connection exhaustion", status="resolved",
                       description="Synthetic demo incident: direct connections exhausted PostgreSQL capacity.",
                       occurred_at=datetime.now(UTC) - timedelta(days=35))
        corroborating = Incident(organization_id=org.id, project_id=project.id,
                                 title="Repeated PostgreSQL connection saturation", status="resolved",
                                 description="Synthetic demo incident confirming the connection-pool failure mode.",
                                 occurred_at=datetime.now(UTC) - timedelta(days=20))
        current = Incident(organization_id=org.id, project_id=project.id,
                           title="Orders API connection pressure after pooler migration", status="open",
                           description="Synthetic demo incident. Inspect the current architecture before reusing historical connection-pool remediation.",
                           occurred_at=datetime.now(UTC))
        db.add_all([old, corroborating, current])
        db.flush()
        remediation = Remediation(
            organization_id=org.id, project_id=project.id,
            title="Bound PostgreSQL client connection pool",
            strategy="Set a bounded client pool size and connection timeout, then restart the service. This action assumes the service connects directly to postgres-primary.",
            root_cause_confidence=0.91, historical_success_rate=0.88,
        )
        db.add(remediation)
        db.flush()

        scope = ArchitectureScope("production", REGION)
        initial_valid = datetime.now(UTC) - timedelta(days=60)
        evidence_by_service = {}
        mode_events = {}
        for name in ("orders-api", "legacy-worker"):
            component = services[name]
            evidence = record_untrusted_evidence(
                db, organization_id=org.id, component_id=component.id,
                provider="synthetic-config-fixture", source_ref=f"fixture://tracelens-demo/{name}/initial",
                evidence_type="architecture_snapshot",
                payload={"attributes": VALUES, "dependencies": [str(services["postgres-primary"].id)]},
                observed_at=initial_valid + timedelta(minutes=1), authority="synthetic",
                environment="production", region=REGION,
                source_metadata={"classification": "synthetic_demo_fixture", "provider_connected": False,
                                 "simulation_only": True},
            )
            evidence_by_service[name] = evidence
            for path, value in VALUES.items():
                event = append_event(db, organization_id=org.id, project_id=project.id, component_id=component.id,
                                     scope=scope, event_kind="attribute_set", valid_from=initial_valid,
                                     evidence_id=evidence.id, actor_user_id=user.id, attribute_path=path,
                                     value=value, note="Synthetic demo configuration fixture; not live provider data.",
                                     allow_untrusted=True)
                if path == "database.connection_mode":
                    mode_events[name] = event
            direct = append_event(
                db, organization_id=org.id, project_id=project.id, component_id=component.id,
                scope=scope, event_kind="dependency_added", valid_from=initial_valid,
                evidence_id=evidence.id, actor_user_id=user.id,
                related_component_id=services["postgres-primary"].id,
                note="Synthetic demo configuration fixture; direct PostgreSQL dependency.",
                allow_untrusted=True)
            evidence_by_service[name] = (evidence, direct)

        for name in ("orders-api", "legacy-worker"):
            component = services[name]
            source_evidence = evidence_by_service[name][0]
            preconditions = [
                {"key": key, "target": "attribute", "path": key, "operator": "equals", "expected": value}
                for key, value in VALUES.items()
            ] + [{"key": "direct PostgreSQL dependency", "target": "dependency",
                  "related": services["postgres-primary"].id, "operator": "exists"}]
            for index, condition in enumerate(preconditions):
                assumption = create_assumption(
                    db, organization_id=org.id, actor=user, remediation_id=remediation.id,
                    component_id=component.id, environment="production", region=REGION,
                    precondition_key=condition["key"], origin="implicit",
                    predicate_target=condition["target"], attribute_path=condition.get("path"),
                    related_component_id=condition.get("related"), operator=condition["operator"],
                    expected=condition.get("expected"), freshness_ttl_seconds=120 * 24 * 60 * 60,
                    required=True, evidence_ids=[source_evidence.id], incident_ids=[old.id, corroborating.id],
                )
                transition_assumption(db, organization_id=org.id, assumption_id=assumption.id,
                                      actor=user, to_status="evidence_linked", reason="Synthetic historical evidence linked")
                # Keep synthetic provenance linked for display, but never promote it
                # through production corroboration or acceptance thresholds.

        migration_valid = datetime.now(UTC) - timedelta(days=8)
        orders = services["orders-api"]
        migration_evidence = record_untrusted_evidence(
            db, organization_id=org.id, component_id=orders.id,
            provider="synthetic-config-fixture", source_ref="fixture://tracelens-demo/orders-api/pgbouncer-migration",
            evidence_type="architecture_snapshot",
            payload={"attributes": {"database.connection_mode": "pgbouncer_transaction"},
                     "dependencies": [str(services["PgBouncer"].id)]},
            observed_at=migration_valid + timedelta(minutes=1), authority="synthetic",
            environment="production", region=REGION,
            source_metadata={"classification": "synthetic_demo_fixture", "provider_connected": False,
                             "simulation_only": True},
        )
        append_event(
            db, organization_id=org.id, project_id=project.id, component_id=orders.id,
            scope=scope, event_kind="attribute_set", valid_from=migration_valid,
            evidence_id=migration_evidence.id, actor_user_id=user.id,
            attribute_path="database.connection_mode", value="pgbouncer_transaction",
            supersedes_event_id=mode_events["orders-api"].id,
            note="Synthetic demo migration to PgBouncer transaction pooling; not live provider data.",
            allow_untrusted=True)
        append_event(db, organization_id=org.id, project_id=project.id, component_id=orders.id,
                     scope=scope, event_kind="dependency_removed", valid_from=migration_valid,
                     evidence_id=migration_evidence.id, actor_user_id=user.id,
                     related_component_id=services["postgres-primary"].id,
                     supersedes_event_id=evidence_by_service["orders-api"][1].id,
                     note="Synthetic demo migration removes direct PostgreSQL dependency.",
                     allow_untrusted=True)
        append_event(db, organization_id=org.id, project_id=project.id, component_id=orders.id,
                     scope=scope, event_kind="dependency_added", valid_from=migration_valid,
                     evidence_id=migration_evidence.id, actor_user_id=user.id,
                     related_component_id=services["PgBouncer"].id,
                     note="Synthetic demo migration adds PgBouncer dependency.",
                     allow_untrusted=True)

        for incident in (old, corroborating):
            db.add(IncidentOutcome(
                organization_id=org.id, project_id=project.id, incident_id=incident.id,
                component_id=orders.id, confirmed_by=user.id,
                root_cause="Unbounded direct PostgreSQL client connections exhausted server capacity.",
                remediation="Configure a bounded connection pool and connection timeout.",
                outcome="Connection count returned within the configured capacity.",
                lessons="This remediation assumes direct PostgreSQL connectivity. Recheck the current architecture before reuse.",
                memory_status="not_configured",
            ))
    print("Created synthetic canonical TraceLens demo.")
    print("Sign in with organization tracelens-demo and sre@tracelens.demo using TRACE_LENS_DEMO_PASSWORD.")
    print("Project: architecture-demo · orders-api is on PgBouncer; legacy-worker remains direct.")


if __name__ == "__main__":
    seed()
