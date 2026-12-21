"""Add project-scoped OTLP credentials with server-side trust classification."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0012_otlp_project_credentials"
down_revision = "0011_outcome_memory_scope"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "otlp_ingest_credentials",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("organization_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("project_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=100), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("trust_classification", sa.String(length=30), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False,
        ),
        sa.CheckConstraint(
            "trust_classification IN ('production','synthetic_lab')",
            name="ck_otlp_credential_trust_classification",
        ),
        sa.ForeignKeyConstraint(["organization_id"], ["organizations.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["project_id"], ["projects.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["created_by"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("project_id", "name", name="uq_otlp_credential_project_name"),
        sa.UniqueConstraint("token_hash"),
    )
    op.create_index(
        "ix_otlp_ingest_credentials_project_id", "otlp_ingest_credentials", ["project_id"],
    )


def downgrade() -> None:
    op.drop_index("ix_otlp_ingest_credentials_project_id", table_name="otlp_ingest_credentials")
    op.drop_table("otlp_ingest_credentials")
