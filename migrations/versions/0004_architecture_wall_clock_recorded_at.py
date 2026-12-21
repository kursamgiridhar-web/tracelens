"""Ensure every append-only provenance row gets a true ingestion timestamp."""

import sqlalchemy as sa
from alembic import op

revision = "0004_wall_clock_arch"
down_revision = "0003_wall_clock_recorded_at"
branch_labels = None
depends_on = None


def upgrade() -> None:
    for table in ("architecture_events", "assumption_sources", "assumption_lifecycle_events"):
        op.alter_column(table, "recorded_at", server_default=sa.text("clock_timestamp()"))


def downgrade() -> None:
    for table in ("assumption_lifecycle_events", "assumption_sources", "architecture_events"):
        op.alter_column(table, "recorded_at", server_default=sa.func.now())
