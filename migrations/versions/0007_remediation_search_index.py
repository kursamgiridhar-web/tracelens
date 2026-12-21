"""Index historical remediation text for PostgreSQL full-text search."""

from alembic import op

revision = "0007_remediation_search"
down_revision = "0006_wall_clock_created"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "CREATE INDEX ix_remediations_search ON remediations USING gin "
        "(to_tsvector('english'::regconfig, title || ' ' || strategy))"
    )


def downgrade() -> None:
    op.execute("DROP INDEX ix_remediations_search")
