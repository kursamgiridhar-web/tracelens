"""Add durable memory critiques and human-reviewed correction proposals.

Revision ID: cmem_20261220_03
Revises: cmem_20261220_02
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "cmem_20261220_03"
down_revision = "cmem_20261220_02"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "memory_critiques",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("outcome_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("memory_version", sa.Integer(), nullable=False),
        sa.Column("requesting_actor_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("deterministic_checks", postgresql.JSONB(), nullable=False),
        sa.Column("llm_summary", sa.Text(), nullable=True),
        sa.Column("llm_findings", postgresql.JSONB(), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("model", sa.String(100), nullable=True),
        sa.Column("prompt_version", sa.String(40), nullable=False),
        sa.Column("schema_version", sa.String(40), nullable=False),
        sa.Column("failure_code", sa.String(80), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("clock_timestamp()")),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["requesting_actor_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(
            ["outcome_id", "memory_version", "organization_id", "project_id"],
            ["incident_outcome_versions.outcome_id", "incident_outcome_versions.version",
             "incident_outcome_versions.organization_id", "incident_outcome_versions.project_id"],
            name="fk_memory_critique_version_scope", ondelete="CASCADE",
        ),
        sa.UniqueConstraint("id", "organization_id", "project_id", name="uq_memory_critique_scope"),
        sa.CheckConstraint("status IN ('completed','unavailable')", name="ck_memory_critique_status"),
    )
    op.create_index(
        "ix_memory_critiques_outcome_version", "memory_critiques",
        ["organization_id", "project_id", "outcome_id", "memory_version", "created_at"],
    )

    op.create_table(
        "memory_correction_proposals",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("outcome_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("base_version", sa.Integer(), nullable=False),
        sa.Column("proposed_snapshot", postgresql.JSONB(), nullable=False),
        sa.Column("change_reason", sa.Text(), nullable=False),
        sa.Column("critique_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("submitted_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("reviewed_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("submitted_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("clock_timestamp()")),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decision_reason", sa.Text(), nullable=True),
        sa.Column("resulting_version", sa.Integer(), nullable=True),
        sa.Column("status", sa.String(30), nullable=False, server_default="pending_review"),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["submitted_by"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["reviewed_by"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(
            ["outcome_id", "organization_id", "project_id"],
            ["incident_outcomes.id", "incident_outcomes.organization_id", "incident_outcomes.project_id"],
            name="fk_memory_proposal_outcome_scope", ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["outcome_id", "base_version", "organization_id", "project_id"],
            ["incident_outcome_versions.outcome_id", "incident_outcome_versions.version",
             "incident_outcome_versions.organization_id", "incident_outcome_versions.project_id"],
            name="fk_memory_proposal_base_version_scope", ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["critique_id", "organization_id", "project_id"],
            ["memory_critiques.id", "memory_critiques.organization_id", "memory_critiques.project_id"],
            name="fk_memory_proposal_critique_scope", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["outcome_id", "resulting_version", "organization_id", "project_id"],
            ["incident_outcome_versions.outcome_id", "incident_outcome_versions.version",
             "incident_outcome_versions.organization_id", "incident_outcome_versions.project_id"],
            name="fk_memory_proposal_result_version_scope", ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("id", "organization_id", "project_id", name="uq_memory_proposal_scope"),
        sa.UniqueConstraint("outcome_id", "resulting_version", name="uq_memory_proposal_result_version"),
        sa.CheckConstraint("status IN ('pending_review','approved','rejected','stale')", name="ck_memory_proposal_status"),
        sa.CheckConstraint(
            "(status = 'approved' AND resulting_version IS NOT NULL) OR "
            "(status <> 'approved' AND resulting_version IS NULL)",
            name="ck_memory_proposal_result_approved",
        ),
    )
    op.create_index(
        "ix_memory_proposals_outcome_status", "memory_correction_proposals",
        ["organization_id", "project_id", "outcome_id", "status", "submitted_at"],
    )
    op.add_column("incident_outcome_versions", sa.Column(
        "source_correction_proposal_id", postgresql.UUID(as_uuid=True), nullable=True,
    ))
    op.create_unique_constraint(
        "uq_outcome_version_correction_proposal", "incident_outcome_versions",
        ["source_correction_proposal_id"],
    )
    op.create_foreign_key(
        "fk_outcome_version_correction_proposal", "incident_outcome_versions",
        "memory_correction_proposals", ["source_correction_proposal_id"], ["id"], ondelete="RESTRICT",
    )

    # Keep the existing trigger attachment and conditions; add immutability for
    # correction-proposal provenance on each outcome-version row.
    op.execute("""
        CREATE OR REPLACE FUNCTION protect_outcome_memory_snapshot() RETURNS trigger AS $$
        BEGIN
            IF ROW(NEW.outcome_id, NEW.version, NEW.organization_id, NEW.project_id,
                   NEW.source_investigation_run_id, NEW.source_correction_proposal_id,
                   NEW.snapshot, NEW.change_reason, NEW.actor_user_id, NEW.created_at)
               IS DISTINCT FROM
               ROW(OLD.outcome_id, OLD.version, OLD.organization_id, OLD.project_id,
                   OLD.source_investigation_run_id, OLD.source_correction_proposal_id,
                   OLD.snapshot, OLD.change_reason, OLD.actor_user_id, OLD.created_at) THEN
                RAISE EXCEPTION 'outcome memory version snapshots are immutable'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;
    """)
    op.execute("""
        CREATE FUNCTION protect_memory_critique() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'memory critiques are immutable'
                USING ERRCODE = '23514';
        END;
        $$ LANGUAGE plpgsql;
    """)
    op.execute("""
        CREATE TRIGGER trg_memory_critique_immutable
        BEFORE UPDATE OR DELETE ON memory_critiques
        FOR EACH ROW EXECUTE FUNCTION protect_memory_critique();
    """)
    op.execute("""
        CREATE FUNCTION protect_memory_correction_proposal() RETURNS trigger AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'memory correction proposals cannot be deleted'
                    USING ERRCODE = '23514';
            END IF;
            IF ROW(NEW.id, NEW.organization_id, NEW.project_id, NEW.outcome_id,
                   NEW.base_version, NEW.proposed_snapshot, NEW.change_reason,
                   NEW.critique_id, NEW.submitted_by, NEW.submitted_at)
               IS DISTINCT FROM
               ROW(OLD.id, OLD.organization_id, OLD.project_id, OLD.outcome_id,
                   OLD.base_version, OLD.proposed_snapshot, OLD.change_reason,
                   OLD.critique_id, OLD.submitted_by, OLD.submitted_at) THEN
                RAISE EXCEPTION 'submitted memory correction proposal content is immutable'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;
    """)
    op.execute("""
        CREATE TRIGGER trg_memory_correction_proposal_immutable
        BEFORE UPDATE OR DELETE ON memory_correction_proposals
        FOR EACH ROW EXECUTE FUNCTION protect_memory_correction_proposal();
    """)


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS trg_memory_correction_proposal_immutable ON memory_correction_proposals")
    op.execute("DROP FUNCTION IF EXISTS protect_memory_correction_proposal()")
    op.execute("DROP TRIGGER IF EXISTS trg_memory_critique_immutable ON memory_critiques")
    op.execute("DROP FUNCTION IF EXISTS protect_memory_critique()")
    op.drop_constraint("fk_outcome_version_correction_proposal", "incident_outcome_versions", type_="foreignkey")
    op.drop_constraint("uq_outcome_version_correction_proposal", "incident_outcome_versions", type_="unique")
    op.drop_column("incident_outcome_versions", "source_correction_proposal_id")
    op.execute("""
        CREATE OR REPLACE FUNCTION protect_outcome_memory_snapshot() RETURNS trigger AS $$
        BEGIN
            IF ROW(NEW.outcome_id, NEW.version, NEW.organization_id, NEW.project_id,
                   NEW.source_investigation_run_id, NEW.snapshot, NEW.change_reason,
                   NEW.actor_user_id, NEW.created_at)
               IS DISTINCT FROM
               ROW(OLD.outcome_id, OLD.version, OLD.organization_id, OLD.project_id,
                   OLD.source_investigation_run_id, OLD.snapshot, OLD.change_reason,
                   OLD.actor_user_id, OLD.created_at) THEN
                RAISE EXCEPTION 'outcome memory version snapshots are immutable'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;
    """)
    op.drop_index("ix_memory_proposals_outcome_status", table_name="memory_correction_proposals")
    op.drop_table("memory_correction_proposals")
    op.drop_index("ix_memory_critiques_outcome_version", table_name="memory_critiques")
    op.drop_table("memory_critiques")
