"""Initial tenant and evidence schema."""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0001_initial"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table("organizations", sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
                    sa.Column("name", sa.String(200), nullable=False), sa.Column("slug", sa.String(100), nullable=False, unique=True),
                    sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False))
    op.create_table("users", sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
                    sa.Column("organization_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
                    sa.Column("email", sa.String(320), nullable=False), sa.Column("password_hash", sa.String(255), nullable=False),
                    sa.Column("role", sa.String(30), nullable=False), sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
                    sa.UniqueConstraint("organization_id", "email"))
    op.create_index("ix_users_organization_id", "users", ["organization_id"])
    op.create_table("projects", sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
                    sa.Column("organization_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
                    sa.Column("name", sa.String(200), nullable=False), sa.Column("slug", sa.String(100), nullable=False),
                    sa.UniqueConstraint("organization_id", "slug"))
    op.create_index("ix_projects_organization_id", "projects", ["organization_id"])
    op.create_table("incidents", sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
                    sa.Column("organization_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
                    sa.Column("project_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
                    sa.Column("title", sa.String(300), nullable=False), sa.Column("description", sa.Text(), nullable=False),
                    sa.Column("status", sa.String(30), nullable=False), sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
                    sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False))
    op.create_index("ix_incidents_organization_id", "incidents", ["organization_id"])
    op.create_index("ix_incidents_project_id", "incidents", ["project_id"])
    op.create_index("ix_incidents_org_created", "incidents", ["organization_id", "created_at"])
    op.create_table("components", sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
                    sa.Column("organization_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
                    sa.Column("project_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("projects.id", ondelete="CASCADE"), nullable=False),
                    sa.Column("external_id", sa.String(200), nullable=False), sa.Column("name", sa.String(200), nullable=False),
                    sa.Column("kind", sa.String(80), nullable=False), sa.Column("environment", sa.String(100), nullable=False),
                    sa.Column("region", sa.String(100)), sa.Column("attributes", postgresql.JSONB(), nullable=False),
                    sa.UniqueConstraint("project_id", "external_id"))
    op.create_index("ix_components_organization_id", "components", ["organization_id"])
    op.create_index("ix_components_project_id", "components", ["project_id"])
    op.create_table("evidence_records", sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
                    sa.Column("organization_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False),
                    sa.Column("incident_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("incidents.id", ondelete="SET NULL")),
                    sa.Column("component_id", postgresql.UUID(as_uuid=True), sa.ForeignKey("components.id", ondelete="SET NULL")),
                    sa.Column("provider", sa.String(100), nullable=False), sa.Column("source_ref", sa.String(500), nullable=False),
                    sa.Column("evidence_type", sa.String(100), nullable=False), sa.Column("payload", postgresql.JSONB(), nullable=False),
                    sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
                    sa.Column("recorded_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
                    sa.Column("authority", sa.String(30), nullable=False), sa.Column("content_hash", sa.String(64)))
    for name, column in [("organization_id", "organization_id"), ("incident_id", "incident_id"), ("component_id", "component_id")]:
        op.create_index(f"ix_evidence_records_{name}", "evidence_records", [column])
    op.create_index("ix_evidence_org_observed", "evidence_records", ["organization_id", "observed_at"])


def downgrade() -> None:
    for table in ("evidence_records", "components", "incidents", "projects", "users", "organizations"):
        op.drop_table(table)
