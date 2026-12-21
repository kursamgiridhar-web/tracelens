"""Add scoped remediation attempts, immutable evaluations and recurrence reviews.

Revision ID: cmem_20261221_01
Revises: cmem_20261220_03
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "cmem_20261221_01"
down_revision = "cmem_20261220_03"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # These tuple keys are redundant with UUID primary keys but allow PostgreSQL
    # to enforce organization/project scope on every new cross-table reference.
    op.create_unique_constraint("uq_incident_scope_identity", "incidents",
                                ["id", "organization_id", "project_id"])
    op.create_unique_constraint("uq_component_scope_identity", "components",
                                ["id", "organization_id", "project_id"])
    op.create_unique_constraint("uq_remediation_scope_identity", "remediations",
                                ["id", "organization_id", "project_id"])
    op.create_unique_constraint(
        "uq_investigation_attempt_scope_identity", "investigation_runs",
        ["id", "organization_id", "project_id", "incident_id", "component_id"],
    )
    op.create_unique_constraint(
        "uq_outcome_attempt_scope_identity", "incident_outcomes",
        ["id", "organization_id", "project_id", "incident_id", "component_id"],
    )

    op.create_table(
        "remediation_attempts",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("remediation_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("incident_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("component_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("investigation_run_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("outcome_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("environment", sa.String(100), nullable=False),
        sa.Column("region", sa.String(100), nullable=True),
        sa.Column("plan_snapshot", postgresql.JSONB(), nullable=False),
        sa.Column("plan_created_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("clock_timestamp()")),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["plan_created_by"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(
            ["remediation_id", "organization_id", "project_id"],
            ["remediations.id", "remediations.organization_id", "remediations.project_id"],
            name="fk_attempt_remediation_scope", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["incident_id", "organization_id", "project_id"],
            ["incidents.id", "incidents.organization_id", "incidents.project_id"],
            name="fk_attempt_incident_scope", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["component_id", "organization_id", "project_id"],
            ["components.id", "components.organization_id", "components.project_id"],
            name="fk_attempt_component_scope", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["investigation_run_id", "organization_id", "project_id", "incident_id", "component_id"],
            ["investigation_runs.id", "investigation_runs.organization_id", "investigation_runs.project_id",
             "investigation_runs.incident_id", "investigation_runs.component_id"],
            name="fk_attempt_investigation_scope", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["outcome_id", "organization_id", "project_id", "incident_id", "component_id"],
            ["incident_outcomes.id", "incident_outcomes.organization_id", "incident_outcomes.project_id",
             "incident_outcomes.incident_id", "incident_outcomes.component_id"],
            name="fk_attempt_outcome_scope", ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("id", "organization_id", "project_id", "component_id",
                            name="uq_remediation_attempt_scope"),
        sa.UniqueConstraint("id", "organization_id", "project_id",
                            name="uq_remediation_attempt_scope_identity"),
        sa.UniqueConstraint("id", "organization_id", "project_id", "incident_id", "component_id",
                            name="uq_remediation_attempt_incident_scope"),
    )
    op.create_index("ix_remediation_attempt_scope_created", "remediation_attempts",
                    ["organization_id", "project_id", "component_id", "created_at"])

    op.create_table(
        "remediation_execution_reports",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("attempt_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("report_number", sa.Integer(), nullable=False),
        sa.Column("executor_label", sa.String(300), nullable=False),
        sa.Column("executor_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("reported_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("executed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("execution_result", sa.String(30), nullable=False),
        sa.Column("details", sa.Text(), nullable=False),
        sa.Column("evidence_ids", postgresql.JSONB(), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("clock_timestamp()")),
        sa.ForeignKeyConstraint(["executor_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["reported_by"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(
            ["attempt_id", "organization_id", "project_id"],
            ["remediation_attempts.id", "remediation_attempts.organization_id", "remediation_attempts.project_id"],
            name="fk_execution_report_attempt_scope", ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("id", "attempt_id", "organization_id", "project_id",
                            name="uq_execution_report_scope"),
        sa.UniqueConstraint("attempt_id", "report_number", name="uq_execution_report_number"),
        sa.CheckConstraint("report_number > 0", name="ck_execution_report_number_positive"),
        sa.CheckConstraint("execution_result IN ('succeeded','failed','rolled_back','partial','unknown')",
                           name="ck_execution_report_result"),
    )
    op.create_index("ix_execution_reports_attempt", "remediation_execution_reports",
                    ["organization_id", "project_id", "attempt_id", "report_number"])

    op.create_table(
        "remediation_execution_decisions",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("report_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("attempt_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("decision_number", sa.Integer(), nullable=False),
        sa.Column("decision", sa.String(20), nullable=False),
        sa.Column("reviewer_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("evidence_ids", postgresql.JSONB(), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("clock_timestamp()")),
        sa.ForeignKeyConstraint(["reviewer_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(
            ["report_id", "attempt_id", "organization_id", "project_id"],
            ["remediation_execution_reports.id", "remediation_execution_reports.attempt_id",
             "remediation_execution_reports.organization_id", "remediation_execution_reports.project_id"],
            name="fk_execution_decision_report_scope", ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("attempt_id", "decision_number", name="uq_execution_decision_number"),
        sa.CheckConstraint("decision_number > 0", name="ck_execution_decision_number_positive"),
        sa.CheckConstraint("decision IN ('confirmed','disputed')", name="ck_execution_decision_value"),
    )
    op.create_index("ix_execution_decision_report", "remediation_execution_decisions",
                    ["organization_id", "project_id", "attempt_id", "report_id", "decision_number"])

    op.create_table(
        "incident_relationships",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("origin_incident_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("later_incident_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("attempt_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("execution_report_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("component_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("environment", sa.String(100), nullable=False),
        sa.Column("region", sa.String(100), nullable=True),
        sa.Column("proposed_type", sa.String(30), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("matching_characteristics", postgresql.JSONB(), nullable=False),
        sa.Column("evidence_ids", postgresql.JSONB(), nullable=False),
        sa.Column("proposed_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("clock_timestamp()")),
        sa.ForeignKeyConstraint(["proposed_by"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(
            ["origin_incident_id", "organization_id", "project_id"],
            ["incidents.id", "incidents.organization_id", "incidents.project_id"],
            name="fk_incident_relationship_origin_scope", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["later_incident_id", "organization_id", "project_id"],
            ["incidents.id", "incidents.organization_id", "incidents.project_id"],
            name="fk_incident_relationship_later_scope", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["component_id", "organization_id", "project_id"],
            ["components.id", "components.organization_id", "components.project_id"],
            name="fk_incident_relationship_component_scope", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["attempt_id", "organization_id", "project_id", "origin_incident_id", "component_id"],
            ["remediation_attempts.id", "remediation_attempts.organization_id",
             "remediation_attempts.project_id", "remediation_attempts.incident_id",
             "remediation_attempts.component_id"],
            name="fk_incident_relationship_attempt_scope", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["execution_report_id", "attempt_id", "organization_id", "project_id"],
            ["remediation_execution_reports.id", "remediation_execution_reports.attempt_id",
             "remediation_execution_reports.organization_id", "remediation_execution_reports.project_id"],
            name="fk_incident_relationship_execution_report_scope", ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("id", "organization_id", "project_id", name="uq_incident_relationship_scope"),
        sa.CheckConstraint("origin_incident_id <> later_incident_id", name="ck_incident_relationship_not_self"),
        sa.CheckConstraint("proposed_type IN ('exact_duplicate','related_recurrence','different_root_cause','uncertain')",
                           name="ck_incident_relationship_type"),
    )
    op.create_index("ix_incident_relationship_attempt", "incident_relationships",
                    ["organization_id", "project_id", "attempt_id", "created_at"])

    op.create_table(
        "incident_relationship_decisions",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("relationship_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("decision_number", sa.Integer(), nullable=False),
        sa.Column("decision", sa.String(40), nullable=False),
        sa.Column("reviewer_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("evidence_ids", postgresql.JSONB(), nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("clock_timestamp()")),
        sa.ForeignKeyConstraint(["reviewer_id"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(
            ["relationship_id", "organization_id", "project_id"],
            ["incident_relationships.id", "incident_relationships.organization_id", "incident_relationships.project_id"],
            name="fk_incident_relationship_decision_scope", ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("relationship_id", "decision_number", name="uq_incident_relationship_decision_number"),
        sa.CheckConstraint("decision_number > 0", name="ck_incident_relationship_decision_number_positive"),
        sa.CheckConstraint("decision IN ('confirmed_exact_recurrence','confirmed_related_recurrence','rejected')",
                           name="ck_incident_relationship_decision_value"),
    )

    op.create_table(
        "remediation_effectiveness_reviews",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("attempt_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("report_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("evaluation_number", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(30), nullable=False),
        sa.Column("plan_snapshot", postgresql.JSONB(), nullable=False),
        sa.Column("observation_window", postgresql.JSONB(), nullable=False),
        sa.Column("baseline_measurements", postgresql.JSONB(), nullable=False),
        sa.Column("post_measurements", postgresql.JSONB(), nullable=False),
        sa.Column("coverage", postgresql.JSONB(), nullable=False),
        sa.Column("evidence_ids", postgresql.JSONB(), nullable=False),
        sa.Column("recurrence_relationship_ids", postgresql.JSONB(), nullable=False),
        sa.Column("reasons", postgresql.JSONB(), nullable=False),
        sa.Column("evaluated_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("evaluated_at", sa.DateTime(timezone=True), nullable=False,
                  server_default=sa.text("clock_timestamp()")),
        sa.ForeignKeyConstraint(["evaluated_by"], ["users.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(
            ["attempt_id", "organization_id", "project_id"],
            ["remediation_attempts.id", "remediation_attempts.organization_id", "remediation_attempts.project_id"],
            name="fk_effectiveness_attempt_scope", ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["report_id", "attempt_id", "organization_id", "project_id"],
            ["remediation_execution_reports.id", "remediation_execution_reports.attempt_id",
             "remediation_execution_reports.organization_id", "remediation_execution_reports.project_id"],
            name="fk_effectiveness_report_scope", ondelete="RESTRICT",
        ),
        sa.UniqueConstraint("attempt_id", "evaluation_number", name="uq_effectiveness_attempt_evaluation"),
        sa.CheckConstraint("evaluation_number > 0", name="ck_effectiveness_evaluation_number_positive"),
        sa.CheckConstraint("status IN ('not_yet_evaluated','effective','ineffective','failed','recurred','partially_effective','inconclusive')",
                           name="ck_effectiveness_status"),
    )
    op.create_index("ix_effectiveness_attempt_history", "remediation_effectiveness_reviews",
                    ["organization_id", "project_id", "attempt_id", "evaluation_number"])

    op.execute("""
        CREATE FUNCTION protect_remediation_effectiveness_history() RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION 'remediation execution and effectiveness history is immutable'
                USING ERRCODE = '23514';
        END;
        $$ LANGUAGE plpgsql;
    """)
    for table in (
        "remediation_attempts", "remediation_execution_reports", "remediation_execution_decisions",
        "incident_relationships", "incident_relationship_decisions", "remediation_effectiveness_reviews",
    ):
        op.execute(f"""
            CREATE TRIGGER trg_{table}_immutable
            BEFORE UPDATE OR DELETE ON {table}
            FOR EACH ROW EXECUTE FUNCTION protect_remediation_effectiveness_history();
        """)


def downgrade() -> None:
    for table in (
        "remediation_effectiveness_reviews", "incident_relationship_decisions", "incident_relationships",
        "remediation_execution_decisions", "remediation_execution_reports", "remediation_attempts",
    ):
        op.execute(f"DROP TRIGGER IF EXISTS trg_{table}_immutable ON {table}")
    op.execute("DROP FUNCTION IF EXISTS protect_remediation_effectiveness_history()")
    op.drop_table("remediation_effectiveness_reviews")
    op.drop_table("incident_relationship_decisions")
    op.drop_table("incident_relationships")
    op.drop_table("remediation_execution_decisions")
    op.drop_table("remediation_execution_reports")
    op.drop_index("ix_remediation_attempt_scope_created", table_name="remediation_attempts")
    op.drop_table("remediation_attempts")
    op.drop_constraint("uq_outcome_attempt_scope_identity", "incident_outcomes", type_="unique")
    op.drop_constraint("uq_investigation_attempt_scope_identity", "investigation_runs", type_="unique")
    op.drop_constraint("uq_remediation_scope_identity", "remediations", type_="unique")
    op.drop_constraint("uq_component_scope_identity", "components", type_="unique")
    op.drop_constraint("uq_incident_scope_identity", "incidents", type_="unique")
