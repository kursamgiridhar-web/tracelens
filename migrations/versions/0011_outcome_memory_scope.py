"""Add an explicit sharing scope for retained incident outcomes."""

import sqlalchemy as sa
from alembic import op

revision = "0011_outcome_memory_scope"
down_revision = "0010_project_alert_followup_jobs"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint("ck_outcome_memory_status", "incident_outcomes", type_="check")
    op.create_check_constraint(
        "ck_outcome_memory_status", "incident_outcomes",
        "memory_status IN ('pending','retained','not_configured','failed','skipped')",
    )
    op.add_column(
        "incident_outcomes",
        sa.Column("memory_scope", sa.String(30), server_default="project", nullable=False),
    )
    op.create_check_constraint(
        "ck_outcome_memory_scope", "incident_outcomes",
        "memory_scope IN ('project','organization')",
    )


def downgrade() -> None:
    op.drop_constraint("ck_outcome_memory_scope", "incident_outcomes", type_="check")
    op.drop_column("incident_outcomes", "memory_scope")
    op.drop_constraint("ck_outcome_memory_status", "incident_outcomes", type_="check")
    op.create_check_constraint(
        "ck_outcome_memory_status", "incident_outcomes",
        "memory_status IN ('pending','retained','not_configured','failed')",
    )
