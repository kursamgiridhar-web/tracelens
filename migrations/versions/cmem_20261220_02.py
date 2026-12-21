"""Report outcome-version trigger rejections as integrity violations.

Revision ID: cmem_20261220_02
Revises: cmem_20261220_01
"""

from alembic import op

revision = "cmem_20261220_02"
down_revision = "cmem_20261220_01"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # SQLSTATE 23514 is PostgreSQL check_violation. Keep trigger conditions and
    # messages intact so SQLAlchemy classifies these rejections as IntegrityError.
    op.execute("""
        CREATE OR REPLACE FUNCTION enforce_current_approved_memory_version() RETURNS trigger AS $$
        DECLARE target_status text;
        BEGIN
            IF NEW.current_approved_memory_version IS NULL THEN RETURN NEW; END IF;
            SELECT review_status INTO target_status
              FROM incident_outcome_versions
             WHERE outcome_id = NEW.id AND version = NEW.current_approved_memory_version;
            IF target_status IS DISTINCT FROM 'approved' THEN
                RAISE EXCEPTION 'current outcome memory version must reference an approved version'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;
    """)
    op.execute("""
        CREATE OR REPLACE FUNCTION protect_current_approved_memory_version() RETURNS trigger AS $$
        BEGIN
            IF (TG_OP = 'DELETE' OR NEW.review_status <> 'approved') AND EXISTS (
                SELECT 1 FROM incident_outcomes
                 WHERE id = OLD.outcome_id AND current_approved_memory_version = OLD.version
                 FOR UPDATE
            ) THEN
                RAISE EXCEPTION 'cannot supersede the current approved outcome memory version'
                    USING ERRCODE = '23514';
            END IF;
            IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;
    """)
    op.execute("""
        CREATE OR REPLACE FUNCTION protect_outcome_memory_snapshot() RETURNS trigger AS $$
        BEGIN
            IF ROW(NEW.outcome_id, NEW.version, NEW.organization_id, NEW.project_id,
                   NEW.source_investigation_run_id, NEW.snapshot, NEW.change_reason,
                   NEW.actor_user_id, NEW.created_at)
               IS DISTINCT FROM
               ROW(OLD.outcome_id, OLD.version, OLD.organization_id, OLD.project_id,
                   OLD.source_investigation_run_id, OLD.snapshot, OLD.change_reason,
                   OLD.actor_user_id, OLD.created_at) THEN
                RAISE EXCEPTION 'outcome memory version snapshots are immutable'
                    USING ERRCODE = '23514';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;
    """)


def downgrade() -> None:
    # Restore the prior trigger function bodies and their original conditions.
    # The downgrade is retained for migration graph reversibility, though normal
    # operations should not roll back an applied integrity migration.
    op.execute("""
        CREATE OR REPLACE FUNCTION enforce_current_approved_memory_version() RETURNS trigger AS $$
        DECLARE target_status text;
        BEGIN
            IF NEW.current_approved_memory_version IS NULL THEN RETURN NEW; END IF;
            SELECT review_status INTO target_status
              FROM incident_outcome_versions
             WHERE outcome_id = NEW.id AND version = NEW.current_approved_memory_version;
            IF target_status IS DISTINCT FROM 'approved' THEN
                RAISE EXCEPTION 'current outcome memory version must reference an approved version';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;
    """)
    op.execute("""
        CREATE OR REPLACE FUNCTION protect_current_approved_memory_version() RETURNS trigger AS $$
        BEGIN
            IF (TG_OP = 'DELETE' OR NEW.review_status <> 'approved') AND EXISTS (
                SELECT 1 FROM incident_outcomes
                 WHERE id = OLD.outcome_id AND current_approved_memory_version = OLD.version
                 FOR UPDATE
            ) THEN
                RAISE EXCEPTION 'cannot supersede the current approved outcome memory version';
            END IF;
            IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;
    """)
    op.execute("""
        CREATE OR REPLACE FUNCTION protect_outcome_memory_snapshot() RETURNS trigger AS $$
        BEGIN
            IF ROW(NEW.outcome_id, NEW.version, NEW.organization_id, NEW.project_id,
                   NEW.source_investigation_run_id, NEW.snapshot, NEW.change_reason,
                   NEW.actor_user_id, NEW.created_at)
               IS DISTINCT FROM
               ROW(OLD.outcome_id, OLD.version, OLD.organization_id, OLD.project_id,
                   OLD.source_investigation_run_id, OLD.snapshot, OLD.change_reason,
                   OLD.actor_user_id, OLD.created_at) THEN
                RAISE EXCEPTION 'outcome memory version snapshots are immutable';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;
    """)
