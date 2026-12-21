"""Record remediation and assumption creation at wall-clock insertion time."""

import sqlalchemy as sa
from alembic import op

revision = "0006_wall_clock_created"
down_revision = "0005_verification_actor"
branch_labels = None
depends_on = None


def upgrade() -> None:
    for table in ("remediations", "operational_assumptions"):
        op.alter_column(table, "created_at", server_default=sa.text("clock_timestamp()"))


def downgrade() -> None:
    for table in ("operational_assumptions", "remediations"):
        op.alter_column(table, "created_at", server_default=sa.func.now())
