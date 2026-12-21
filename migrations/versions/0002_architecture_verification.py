"""Bi-temporal architecture, provenance, assumptions, and Arbiter results."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0002_architecture_verification"
down_revision = "0001_initial"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("evidence_records", sa.Column("verified_at", sa.DateTime(timezone=True)))
    op.add_column("evidence_records", sa.Column("source_kind", sa.String(30), nullable=False, server_default="human"))
    op.add_column("evidence_records", sa.Column("environment", sa.String(100)))
    op.add_column("evidence_records", sa.Column("region", sa.String(100)))
    op.add_column("evidence_records", sa.Column("source_metadata", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")))
    op.add_column("evidence_records", sa.Column("confidence", sa.Float()))
    op.alter_column("evidence_records", "recorded_at",
                    server_default=sa.text("clock_timestamp()"))
    op.create_check_constraint("ck_evidence_authority", "evidence_records",
                               "authority IN ('authoritative','corroborated','unverified','synthetic')")
    op.create_check_constraint("ck_evidence_source_kind", "evidence_records",
                               "source_kind IN ('provider','human','llm','synthetic')")
    op.create_check_constraint("ck_authoritative_evidence_provenance", "evidence_records",
                               "authority != 'authoritative' OR (source_kind = 'provider' AND verified_at IS NOT NULL)")

    op.create_table(
        "architecture_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("component_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("components.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("environment", sa.String(100), nullable=False),
        sa.Column("region", sa.String(100)),
        sa.Column("event_kind", sa.String(40), nullable=False),
        sa.Column("attribute_path", sa.String(300)),
        sa.Column("value", postgresql.JSONB()),
        sa.Column("related_component_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("components.id", ondelete="RESTRICT")),
        sa.Column("identity_value", sa.String(300)),
        sa.Column("valid_from", sa.DateTime(timezone=True), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), server_default=sa.text("clock_timestamp()"), nullable=False),
        sa.Column("sequence_no", sa.BigInteger(), sa.Identity(), nullable=False, unique=True),
        sa.Column("supersedes_event_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("architecture_events.id", ondelete="RESTRICT")),
        sa.Column("evidence_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("evidence_records.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("actor_user_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("note", sa.Text()),
        sa.CheckConstraint("event_kind IN ('attribute_set','attribute_removed','dependency_added','dependency_removed','identity_changed')", name="ck_arch_event_kind"),
        sa.CheckConstraint("(event_kind IN ('attribute_set','attribute_removed') AND attribute_path IS NOT NULL) OR (event_kind IN ('dependency_added','dependency_removed') AND related_component_id IS NOT NULL) OR (event_kind = 'identity_changed' AND identity_value IS NOT NULL)", name="ck_arch_event_payload_shape"),
    )
    op.create_index("ix_arch_events_scope_valid", "architecture_events",
                    ["organization_id", "component_id", "environment", "region", "valid_from", "sequence_no"])
    op.create_index("ix_arch_events_scope_recorded", "architecture_events",
                    ["organization_id", "component_id", "environment", "region", "recorded_at"])

    op.create_table(
        "remediations",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("title", sa.String(300), nullable=False), sa.Column("strategy", sa.Text(), nullable=False),
        sa.Column("root_cause_confidence", sa.Float()), sa.Column("historical_success_rate", sa.Float()),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("clock_timestamp()"), nullable=False),
    )
    op.create_index("ix_remediations_org_project", "remediations", ["organization_id", "project_id"])

    op.create_table(
        "operational_assumptions",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
        sa.Column("remediation_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("remediations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("component_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("components.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("environment", sa.String(100), nullable=False), sa.Column("region", sa.String(100)),
        sa.Column("precondition_key", sa.String(100), nullable=False),
        sa.Column("origin", sa.String(20), nullable=False),
        sa.Column("lifecycle_status", sa.String(30), nullable=False, server_default="candidate"),
        sa.Column("predicate_target", sa.String(20), nullable=False),
        sa.Column("attribute_path", sa.String(300)),
        sa.Column("related_component_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("components.id", ondelete="RESTRICT")),
        sa.Column("operator", sa.String(20), nullable=False),
        sa.Column("expected", postgresql.JSONB()),
        sa.Column("freshness_ttl_seconds", sa.Integer(), nullable=False),
        sa.Column("required", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("clock_timestamp()"), nullable=False),
        sa.CheckConstraint("origin IN ('explicit','implicit')", name="ck_assumption_origin"),
        sa.CheckConstraint("lifecycle_status IN ('candidate','evidence_linked','corroborated','accepted','rejected')", name="ck_assumption_lifecycle"),
        sa.CheckConstraint("predicate_target IN ('attribute','dependency')", name="ck_assumption_target"),
        sa.CheckConstraint("operator IN ('equals','not_equals','in','exists','absent')", name="ck_assumption_operator"),
        sa.CheckConstraint("freshness_ttl_seconds > 0", name="ck_assumption_ttl_positive"),
    )
    op.create_index("ix_assumptions_remediation_component", "operational_assumptions", ["remediation_id", "component_id"])

    op.create_table(
        "assumption_sources",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("assumption_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("operational_assumptions.id", ondelete="CASCADE"), nullable=False),
        sa.Column("evidence_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("evidence_records.id", ondelete="RESTRICT")),
        sa.Column("incident_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("incidents.id", ondelete="RESTRICT")),
        sa.Column("source_ref", sa.String(500), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), server_default=sa.text("clock_timestamp()"), nullable=False),
        sa.CheckConstraint("evidence_id IS NOT NULL OR incident_id IS NOT NULL", name="ck_assumption_source_has_ref"),
        sa.UniqueConstraint("assumption_id", "evidence_id", name="uq_assumption_source_evidence"),
        sa.UniqueConstraint("assumption_id", "incident_id", name="uq_assumption_source_incident"),
    )

    op.create_table(
        "assumption_lifecycle_events",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("assumption_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("operational_assumptions.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("from_status", sa.String(30)), sa.Column("to_status", sa.String(30), nullable=False),
        sa.Column("actor_user_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), server_default=sa.text("clock_timestamp()"), nullable=False),
    )
    op.create_index("ix_assumption_lifecycle_history", "assumption_lifecycle_events", ["assumption_id", "recorded_at"])

    op.create_table(
        "verification_results",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
        sa.Column("remediation_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("remediations.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("component_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("components.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("incident_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("incidents.id", ondelete="SET NULL")),
        sa.Column("environment", sa.String(100), nullable=False), sa.Column("region", sa.String(100)),
        sa.Column("verdict", sa.String(30), nullable=False), sa.Column("explanation", postgresql.JSONB(), nullable=False),
        sa.Column("policy_version", sa.String(50), nullable=False),
        sa.Column("evaluated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("verdict IN ('APPLICABLE','CONTRADICTED','REQUIRES_REVALIDATION')", name="ck_verification_verdict"),
    )
    op.create_index("ix_verification_org_evaluated", "verification_results", ["organization_id", "evaluated_at"])

    op.execute("""
        CREATE FUNCTION tracelens_reject_append_only_mutation() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'table % is append-only; record a superseding event instead', TG_TABLE_NAME;
        END;
        $$;
    """)
    for table in ("architecture_events", "assumption_lifecycle_events", "verification_results"):
        op.execute(f"CREATE TRIGGER {table}_append_only BEFORE UPDATE OR DELETE ON {table} FOR EACH ROW EXECUTE FUNCTION tracelens_reject_append_only_mutation()")


def downgrade() -> None:
    for table in ("verification_results", "assumption_lifecycle_events", "architecture_events"):
        op.execute(f"DROP TRIGGER IF EXISTS {table}_append_only ON {table}")
    op.execute("DROP FUNCTION IF EXISTS tracelens_reject_append_only_mutation()")
    for table in ("verification_results", "assumption_lifecycle_events", "assumption_sources", "operational_assumptions", "remediations", "architecture_events"):
        op.drop_table(table)
    op.drop_constraint("ck_authoritative_evidence_provenance", "evidence_records", type_="check")
    op.drop_constraint("ck_evidence_source_kind", "evidence_records", type_="check")
    op.drop_constraint("ck_evidence_authority", "evidence_records", type_="check")
    for column in ("confidence", "source_metadata", "region", "environment", "source_kind", "verified_at"):
        op.drop_column("evidence_records", column)
