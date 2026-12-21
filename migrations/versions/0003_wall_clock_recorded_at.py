"""Use wall-clock ingestion time for evidence temporal cutoffs."""

import sqlalchemy as sa
from alembic import op

revision = "0003_wall_clock_recorded_at"
down_revision = "0002_architecture_verification"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.alter_column("evidence_records", "recorded_at",
                    server_default=sa.text("clock_timestamp()"))


def downgrade() -> None:
    op.alter_column("evidence_records", "recorded_at",
                    server_default=sa.func.now())
