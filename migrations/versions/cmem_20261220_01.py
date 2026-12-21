"""Add structured outcome versions and durable Hindsight retention outbox.

Revision ID: cmem_20261220_01
Revises: 0012_otlp_project_credentials
"""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID, uuid4

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import Session

revision = "cmem_20261220_01"
down_revision = "0012_otlp_project_credentials"
branch_labels = None
depends_on = None


def _source_run(bind: sa.Connection, outcome: sa.Row) -> tuple[UUID | None, dict]:
    rows = bind.execute(sa.text(
        "SELECT r.id, r.report, c.environment, c.region, i.occurred_at FROM investigation_runs r "
        "JOIN components c ON c.id=r.component_id "
        "JOIN incidents i ON i.id=r.incident_id "
        "WHERE r.organization_id=:org AND r.project_id=:project AND r.incident_id=:incident "
        "AND r.component_id=:component AND r.status='completed'"
    ), {"org": outcome.organization_id, "project": outcome.project_id,
        "incident": outcome.incident_id, "component": outcome.component_id}).mappings()
    for row in rows:
        report = row["report"] if isinstance(row["report"], dict) else {}
        association = report.get("outcome_confirmation")
        if (isinstance(association, dict)
                and association.get("outcome_id") == str(outcome.id)
                and association.get("source_investigation_run_id") == str(row["id"])):
            context = association.get("architecture_context")
            expected_scope = {
                "organization_id": str(outcome.organization_id),
                "project_id": str(outcome.project_id), "incident_id": str(outcome.incident_id),
                "component_id": str(outcome.component_id),
                "environment": row.environment, "region": row.region,
            }
            snapshot = context.get("snapshot") if isinstance(context, dict) else None
            times_valid = False
            if isinstance(context, dict):
                try:
                    valid_time = datetime.fromisoformat(str(context["valid_time"]).replace("Z", "+00:00"))
                    known_at = datetime.fromisoformat(str(context["known_at"]).replace("Z", "+00:00"))
                    times_valid = (
                        valid_time.tzinfo is not None and known_at.tzinfo is not None
                        and row.occurred_at is not None and valid_time == row.occurred_at
                        and known_at >= valid_time
                    )
                except (KeyError, TypeError, ValueError):
                    pass
            if (not isinstance(context, dict) or context.get("scope") != expected_scope
                    or context.get("status") != "historical"
                    or context.get("mode") != "historical_incident" or not times_valid
                    or context.get("source_investigation_run_id") not in (None, str(row["id"]))
                    or not isinstance(snapshot, dict)
                    or not isinstance(snapshot.get("attributes"), dict)
                    or not isinstance(snapshot.get("dependencies"), list)
                    or not isinstance(snapshot.get("conflicts"), dict)
                    or not isinstance(snapshot.get("event_ids"), list)
                    or not all(isinstance(event_id, str) for event_id in snapshot["event_ids"])):
                context = {"status": "unknown", "reason": "persisted_snapshot_missing_or_incomplete"}
            return row["id"], context
    return None, {"status": "unknown", "reason": "no_verified_source_investigation_run"}


def _eligible_pending(bind: sa.Connection, row: sa.Row, session: Session) -> bool:
    if (row.confirmed_by is None or row.memory_scope not in {"project", "organization"}
            or row.incident_status != "resolved" or not row.component_matches
            or not row.incident_matches or not row.project_matches):
        return False
    from backend.services.simulation import is_simulation_project
    return not is_simulation_project(session, row.organization_id, row.project_id)


def _legacy_status(status: str | None, memory_id: str | None, *, eligible: bool,
                   scope_valid: bool) -> str:
    if not scope_valid:
        return "reconciliation_required"
    if status == "pending":
        return "queued" if eligible else "skipped"
    if status == "retained":
        return "succeeded" if memory_id else "reconciliation_required"
    if status == "not_configured":
        return "blocked"
    if status == "failed":
        return "reconciliation_required"
    if status == "skipped":
        return "skipped"
    return "reconciliation_required"


def upgrade() -> None:
    op.add_column("incident_outcomes", sa.Column("current_approved_memory_version", sa.Integer(), nullable=True))
    op.create_unique_constraint(
        "uq_outcome_scope_identity", "incident_outcomes", ["id", "organization_id", "project_id"],
    )
    op.create_table(
        "incident_outcome_versions",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("outcome_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("source_investigation_run_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("snapshot", postgresql.JSONB(), nullable=False),
        sa.Column("review_status", sa.String(20), nullable=False, server_default="approved"),
        sa.Column("change_reason", sa.Text(), nullable=False, server_default="initial confirmed outcome"),
        sa.Column("actor_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("clock_timestamp()")),
        sa.ForeignKeyConstraint(["outcome_id", "organization_id", "project_id"],
                                ["incident_outcomes.id", "incident_outcomes.organization_id", "incident_outcomes.project_id"],
                                name="fk_outcome_version_scope", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["source_investigation_run_id"], ["investigation_runs.id"],
                                name="fk_outcome_version_source_run", ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["actor_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.UniqueConstraint("outcome_id", "version", name="uq_outcome_memory_version"),
        sa.UniqueConstraint("outcome_id", "version", "organization_id", "project_id",
                            name="uq_outcome_version_scope"),
        sa.CheckConstraint("version > 0", name="ck_outcome_memory_version_positive"),
        sa.CheckConstraint("review_status IN ('approved','superseded')", name="ck_outcome_memory_review_status"),
    )
    op.create_index("ix_outcome_versions_project_created", "incident_outcome_versions",
                    ["organization_id", "project_id", "created_at"])
    op.create_table(
        "memory_retention_jobs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("outcome_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("memory_version", sa.Integer(), nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("status", sa.String(30), nullable=False),
        sa.Column("attempt_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("available_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("clock_timestamp()")),
        sa.Column("lease_owner", sa.String(200), nullable=True),
        sa.Column("lease_token", sa.String(64), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error_code", sa.String(100), nullable=True),
        sa.Column("provider_document_id", sa.String(300), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("clock_timestamp()")),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False, server_default=sa.text("clock_timestamp()")),
        sa.ForeignKeyConstraint(["outcome_id"], ["incident_outcomes.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["outcome_id", "memory_version"],
                                ["incident_outcome_versions.outcome_id", "incident_outcome_versions.version"],
                                name="fk_memory_retention_version", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["outcome_id", "memory_version", "organization_id", "project_id"],
                                ["incident_outcome_versions.outcome_id", "incident_outcome_versions.version",
                                 "incident_outcome_versions.organization_id", "incident_outcome_versions.project_id"],
                                name="fk_memory_retention_version_scope", ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.UniqueConstraint("outcome_id", "memory_version", name="uq_memory_retention_outcome_version"),
        sa.CheckConstraint("status IN ('queued','leased','retry_wait','succeeded','blocked','failed','skipped','reconciliation_required')", name="ck_memory_retention_status"),
        sa.CheckConstraint("attempt_count >= 0", name="ck_memory_retention_attempt_count"),
    )
    op.create_index("ix_memory_retention_due", "memory_retention_jobs", ["status", "available_at", "created_at"])
    op.create_index("ix_memory_retention_lease_expiry", "memory_retention_jobs", ["status", "lease_expires_at"])

    bind = op.get_bind()
    session = Session(bind=bind)
    try:
        rows = bind.execute(sa.text(
        "SELECT o.*, i.status AS incident_status, i.title AS incident_title, "
            "c.external_id AS component_external_id, c.environment, c.region, "
            "(c.id IS NOT NULL AND c.organization_id=o.organization_id AND c.project_id=o.project_id) AS component_matches, "
            "(i.id IS NOT NULL AND i.organization_id=o.organization_id AND i.project_id=o.project_id) AS incident_matches, "
            "(p.id IS NOT NULL AND p.organization_id=o.organization_id) AS project_matches "
            "FROM incident_outcomes o LEFT JOIN incidents i ON i.id=o.incident_id "
            "LEFT JOIN components c ON c.id=o.component_id "
            "LEFT JOIN projects p ON p.id=o.project_id ORDER BY o.confirmed_at, o.id"
        )).mappings().all()
        now = datetime.now(timezone.utc)
        for row in rows:
            source_run_id, architecture = _source_run(bind, row)
            snapshot = {
                "root_cause": row.root_cause, "remediation": row.remediation,
                "outcome": row.outcome, "lessons": row.lessons,
                "organization_id": str(row.organization_id), "project_id": str(row.project_id),
                "incident_id": str(row.incident_id), "component_id": str(row.component_id),
                "incident_title": row.incident_title,
                "component_external_id": row.component_external_id,
                "environment": row.environment, "region": row.region,
                "memory_scope": row.memory_scope if row.memory_scope in {"project", "organization"} else None,
                "architecture_context": architecture,
                "source_investigation_run_id": str(source_run_id) if source_run_id else None,
                "confirmed_at": row.confirmed_at.isoformat() if row.confirmed_at else None,
                "trust_classification": "confirmed_production_incident_outcome",
            }
            bind.execute(sa.text(
                "INSERT INTO incident_outcome_versions "
                "(id,outcome_id,version,organization_id,project_id,source_investigation_run_id,snapshot,review_status,change_reason,actor_user_id,created_at) "
                "VALUES (:id,:outcome,1,:org,:project,:source,CAST(:snapshot AS jsonb),'approved','legacy outcome snapshot',:actor,:created)"
            ), {"id": uuid4(), "outcome": row.id,
                "org": row.organization_id, "project": row.project_id, "source": source_run_id,
                "snapshot": __import__("json").dumps(snapshot), "actor": row.confirmed_by,
                "created": row.confirmed_at or now})
            bind.execute(sa.text(
                "UPDATE incident_outcomes SET current_approved_memory_version=1 WHERE id=:id"
            ), {"id": row.id})

            scope_valid = row.memory_scope in {"project", "organization"}
            eligible = _eligible_pending(bind, row, session) if row.memory_status == "pending" else False
            job_status = _legacy_status(
                row.memory_status, row.memory_id, eligible=eligible, scope_valid=scope_valid,
            )
            bind.execute(sa.text(
                "INSERT INTO memory_retention_jobs "
                "(id,outcome_id,memory_version,organization_id,project_id,status,attempt_count,available_at,last_error_code,provider_document_id,completed_at,created_at,updated_at) "
                "VALUES (:id,:outcome,1,:org,:project,:status,0,:available,:error,:document,:completed,:created,:updated)"
            ), {"id": uuid4(), "outcome": row.id,
                "org": row.organization_id, "project": row.project_id, "status": job_status,
                "available": now,
                "error": (
                    "legacy_state_requires_reconciliation" if job_status == "reconciliation_required"
                    else "hindsight_not_configured" if job_status == "blocked" else None
                ),
                "document": str(row.memory_id) if job_status == "succeeded" else None,
                "completed": row.memory_attempted_at if job_status == "succeeded" else None,
                "created": now, "updated": now})
    finally:
        session.close()

    op.execute("""
        CREATE FUNCTION enforce_current_approved_memory_version() RETURNS trigger AS $$
        DECLARE target_status text;
        BEGIN
            IF NEW.current_approved_memory_version IS NULL THEN RETURN NEW; END IF;
            SELECT review_status INTO target_status
              FROM incident_outcome_versions
             WHERE outcome_id = NEW.id AND version = NEW.current_approved_memory_version;
            IF target_status IS DISTINCT FROM 'approved' THEN
                RAISE EXCEPTION 'current outcome memory version must reference an approved version';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;
    """)
    op.execute("""
        CREATE TRIGGER trg_outcome_current_approved_memory_version
        BEFORE INSERT OR UPDATE OF current_approved_memory_version ON incident_outcomes
        FOR EACH ROW EXECUTE FUNCTION enforce_current_approved_memory_version();
    """)
    op.execute("""
        CREATE FUNCTION protect_current_approved_memory_version() RETURNS trigger AS $$
        BEGIN
            IF (TG_OP = 'DELETE' OR NEW.review_status <> 'approved') AND EXISTS (
                SELECT 1 FROM incident_outcomes
                 WHERE id = OLD.outcome_id AND current_approved_memory_version = OLD.version
                 FOR UPDATE
            ) THEN
                RAISE EXCEPTION 'cannot supersede the current approved outcome memory version';
            END IF;
            IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;
    """)
    op.execute("""
        CREATE TRIGGER trg_protect_current_approved_memory_version
        BEFORE UPDATE OF review_status OR DELETE ON incident_outcome_versions
        FOR EACH ROW EXECUTE FUNCTION protect_current_approved_memory_version();
    """)
    op.execute("""
        CREATE FUNCTION protect_outcome_memory_snapshot() RETURNS trigger AS $$
        BEGIN
            IF ROW(NEW.outcome_id, NEW.version, NEW.organization_id, NEW.project_id,
                   NEW.source_investigation_run_id, NEW.snapshot, NEW.change_reason,
                   NEW.actor_user_id, NEW.created_at)
               IS DISTINCT FROM
               ROW(OLD.outcome_id, OLD.version, OLD.organization_id, OLD.project_id,
                   OLD.source_investigation_run_id, OLD.snapshot, OLD.change_reason,
                   OLD.actor_user_id, OLD.created_at) THEN
                RAISE EXCEPTION 'outcome memory version snapshots are immutable';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;
    """)
    op.execute("""
        CREATE TRIGGER trg_protect_outcome_memory_snapshot
        BEFORE UPDATE ON incident_outcome_versions
        FOR EACH ROW EXECUTE FUNCTION protect_outcome_memory_snapshot();
    """)

def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS trg_protect_outcome_memory_snapshot ON incident_outcome_versions")
    op.execute("DROP FUNCTION IF EXISTS protect_outcome_memory_snapshot()")
    op.execute("DROP TRIGGER IF EXISTS trg_protect_current_approved_memory_version ON incident_outcome_versions")
    op.execute("DROP FUNCTION IF EXISTS protect_current_approved_memory_version()")
    op.execute("DROP TRIGGER IF EXISTS trg_outcome_current_approved_memory_version ON incident_outcomes")
    op.execute("DROP FUNCTION IF EXISTS enforce_current_approved_memory_version()")
    op.drop_table("memory_retention_jobs")
    op.drop_index("ix_outcome_versions_project_created", table_name="incident_outcome_versions")
    op.drop_table("incident_outcome_versions")
    op.drop_constraint("uq_outcome_scope_identity", "incident_outcomes", type_="unique")
    op.drop_column("incident_outcomes", "current_approved_memory_version")
