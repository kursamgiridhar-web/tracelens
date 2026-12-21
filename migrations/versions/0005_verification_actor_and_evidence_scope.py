"""Persist verifier actor and tighten evidence scope/provenance constraints."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0005_verification_actor"
down_revision = "0004_wall_clock_arch"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "verification_results",
        sa.Column("actor_user_id", postgresql.UUID(as_uuid=True),
                  sa.ForeignKey("users.id", ondelete="SET NULL")),
    )
    op.create_check_constraint(
        "ck_evidence_confidence_range", "evidence_records",
        "confidence IS NULL OR (confidence >= 0 AND confidence <= 1)",
    )
    op.create_index(
        "ix_evidence_scoped_observed", "evidence_records",
        ["organization_id", "component_id", "environment", "region", "observed_at"],
    )
    op.execute(
        "CREATE TRIGGER assumption_sources_append_only BEFORE UPDATE OR DELETE "
        "ON assumption_sources FOR EACH ROW "
        "EXECUTE FUNCTION tracelens_reject_append_only_mutation()"
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS assumption_sources_append_only ON assumption_sources")
    op.drop_index("ix_evidence_scoped_observed", table_name="evidence_records")
    op.drop_constraint("ck_evidence_confidence_range", "evidence_records", type_="check")
    op.drop_column("verification_results", "actor_user_id")
