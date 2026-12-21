"""Persist confirmed incident outcomes for experience memory."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0009_incident_outcomes"
down_revision = "0008_investigation_runs"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "incident_outcomes",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("incident_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("component_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("confirmed_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("root_cause", sa.Text(), nullable=False),
        sa.Column("remediation", sa.Text(), nullable=False),
        sa.Column("outcome", sa.Text(), nullable=False),
        sa.Column("lessons", sa.Text(), nullable=False),
        sa.Column("memory_status", sa.String(30), nullable=False),
        sa.Column("memory_id", sa.String(300), nullable=True),
        sa.Column("memory_error", sa.String(1000), nullable=True),
        sa.Column("confirmed_at", sa.DateTime(timezone=True), server_default=sa.text("clock_timestamp()"), nullable=False),
        sa.Column("memory_attempted_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("memory_status IN ('pending','retained','not_configured','failed')", name="ck_outcome_memory_status"),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["component_id"], ["components.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["confirmed_by"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("organization_id", "incident_id", name="uq_outcome_org_incident"),
    )
    op.create_index("ix_outcomes_org_confirmed", "incident_outcomes", ["organization_id", "confirmed_at"])


def downgrade() -> None:
    op.drop_index("ix_outcomes_org_confirmed", table_name="incident_outcomes")
    op.drop_table("incident_outcomes")
