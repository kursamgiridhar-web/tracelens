"""PostgreSQL-backed worker for durable LangGraph investigation jobs.

Run as a separate Railway process with ``python -m backend.worker``. PostgreSQL
row locks allow multiple worker replicas without Redis or duplicate job claims.
"""

from __future__ import annotations

import logging
import os
import random
import signal
import socket
import time
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID, uuid4

import httpx
from sqlalchemy import or_, select, update
from sqlalchemy.orm import Session

from backend.database import SessionLocal
from backend.models import (
    IncidentOutcome,
    IncidentOutcomeVersion,
    InvestigationJob,
    InvestigationRun,
    MemoryRetentionJob,
    User,
)
from backend.services.experience_memory import memory_document_id, retain_outcome
from backend.services.investigation import run_investigation

logger = logging.getLogger("tracelens.worker")
MAX_ATTEMPTS = 3
MEMORY_MAX_ATTEMPTS = 5
MEMORY_LEASE = timedelta(minutes=2)
MEMORY_BACKOFF_CAP_SECONDS = 900
STALE_AFTER = timedelta(minutes=10)
POLL_SECONDS = 2
_stopping = False


def _recover_stale_jobs(db: Session, now: datetime) -> None:
    stale = list(db.scalars(select(InvestigationJob).where(
        InvestigationJob.status == "running",
        InvestigationJob.updated_at < now - STALE_AFTER,
    ).with_for_update(skip_locked=True).limit(100)))
    for job in stale:
        if job.attempts < MAX_ATTEMPTS:
            job.status = "queued"
            job.error = "Worker lease expired; safely returned to queue"
        else:
            job.status = "failed"
            job.error = "Worker lease expired after maximum attempts"
        job.updated_at = now
    if stale:
        db.commit()


def _claim_one(db: Session) -> UUID | None:
    now = datetime.now(timezone.utc)
    _recover_stale_jobs(db, now)
    job = db.scalar(select(InvestigationJob).where(
        InvestigationJob.status == "queued", InvestigationJob.attempts < MAX_ATTEMPTS,
    ).order_by(InvestigationJob.created_at, InvestigationJob.id)
      .with_for_update(skip_locked=True).limit(1))
    if job is None:
        db.rollback()
        return None
    job.status = "running"
    job.attempts += 1
    job.error = None
    job.updated_at = now
    job_id = job.id
    db.commit()
    return job_id


def process_job(job_id: UUID, *, session_factory=SessionLocal) -> None:
    with session_factory() as db:
        job = db.scalar(select(InvestigationJob).where(InvestigationJob.id == job_id).with_for_update())
        if job is None or job.status != "running":
            return
        actor = db.get(User, job.actor_user_id) if job.actor_user_id else None
        if actor is None:
            job.status = "failed"
            job.error = "Investigation requester is no longer available"
            job.updated_at = datetime.now(timezone.utc)
            db.commit()
            return
        request: dict[str, Any] = job.request
        try:
            report = run_investigation(
                db=db, organization_id=job.organization_id, actor=actor,
                incident_id=job.incident_id, component_id=job.component_id,
                environment=request["environment"], region=request.get("region"),
                query=request.get("query", ""),
            )
            run = InvestigationRun(
                organization_id=job.organization_id, project_id=job.project_id,
                incident_id=job.incident_id, component_id=job.component_id,
                actor_user_id=actor.id, status="completed", report=report,
            )
            db.add(run)
            db.flush()
            job.investigation_id = run.id
            job.status = "completed"
            job.error = None
            job.updated_at = datetime.now(timezone.utc)
            db.commit()
        except Exception as exc:
            db.rollback()
            job = db.scalar(select(InvestigationJob).where(InvestigationJob.id == job_id).with_for_update())
            if job is None:
                return
            job.error = f"Investigation failed ({type(exc).__name__})"
            job.status = "queued" if job.attempts < MAX_ATTEMPTS else "failed"
            job.updated_at = datetime.now(timezone.utc)
            logger.exception("Investigation job failed", extra={
                "job_id": str(job.id), "organization_id": str(job.organization_id),
                "attempt": job.attempts,
            })
            db.commit()


def _recover_stale_memory_jobs(db: Session, now: datetime) -> None:
    jobs = list(db.scalars(select(MemoryRetentionJob).where(
        MemoryRetentionJob.status == "leased",
        or_(MemoryRetentionJob.lease_expires_at.is_(None), MemoryRetentionJob.lease_expires_at <= now),
    ).with_for_update(skip_locked=True).limit(100)))
    for job in jobs:
        job.lease_owner = None
        job.lease_token = None
        job.lease_expires_at = None
        job.updated_at = now
        if job.attempt_count >= MEMORY_MAX_ATTEMPTS:
            job.status = "failed"
            job.last_error_code = "lease_expired_max_attempts"
        else:
            job.status = "retry_wait"
            job.last_error_code = "lease_expired"
            job.available_at = now
    if jobs:
        db.commit()


def _claim_one_memory_job(db: Session, *, owner: str | None = None) -> tuple[UUID, str] | None:
    now = datetime.now(timezone.utc)
    _recover_stale_memory_jobs(db, now)
    job = db.scalar(select(MemoryRetentionJob).where(
        MemoryRetentionJob.status.in_(("queued", "retry_wait")),
        MemoryRetentionJob.available_at <= now,
        MemoryRetentionJob.attempt_count < MEMORY_MAX_ATTEMPTS,
    ).order_by(MemoryRetentionJob.available_at, MemoryRetentionJob.created_at, MemoryRetentionJob.id)
      .with_for_update(skip_locked=True).limit(1))
    if job is None:
        db.rollback()
        return None
    token = uuid4().hex
    job.status = "leased"
    job.lease_owner = owner or f"{socket.gethostname()}:{os.getpid()}"
    job.lease_token = token
    job.lease_expires_at = now + MEMORY_LEASE
    job.attempt_count += 1
    job.updated_at = now
    job_id = job.id
    db.commit()
    return job_id, token


def _complete_memory_job(
    job_id: UUID, lease_token: str, *, status: str,
    document_id: str | None = None, error_code: str | None = None,
    available_at: datetime | None = None, session_factory=SessionLocal,
) -> bool:
    now = datetime.now(timezone.utc)
    values: dict[str, Any] = {
        "status": status, "last_error_code": error_code,
        "lease_owner": None, "lease_token": None, "lease_expires_at": None,
        "updated_at": now,
    }
    if status == "succeeded":
        values.update(provider_document_id=document_id, completed_at=now)
    elif status == "retry_wait" and available_at is not None:
        values["available_at"] = available_at
    with session_factory() as db:
        result = db.execute(update(MemoryRetentionJob).where(
            MemoryRetentionJob.id == job_id,
            MemoryRetentionJob.lease_token == lease_token,
            MemoryRetentionJob.status == "leased",
        ).values(**values))
        db.commit()
        return result.rowcount == 1


def process_memory_job(
    job_id: UUID, lease_token: str, *, session_factory=SessionLocal,
    retain=retain_outcome, now_fn=lambda: datetime.now(timezone.utc),
    jitter_fn=random.uniform,
) -> None:
    """Deliver one approved snapshot outside a transaction; lease-token guards completion."""
    from backend.config import get_settings

    with session_factory() as db:
        job = db.scalar(select(MemoryRetentionJob).where(
            MemoryRetentionJob.id == job_id, MemoryRetentionJob.lease_token == lease_token,
            MemoryRetentionJob.status == "leased",
        ))
        if job is None:
            return
        outcome = db.get(IncidentOutcome, job.outcome_id)
        version = db.scalar(select(IncidentOutcomeVersion).where(
            IncidentOutcomeVersion.outcome_id == job.outcome_id,
            IncidentOutcomeVersion.version == job.memory_version,
        ))
        if (outcome is None or version is None or version.review_status != "approved"
                or outcome.current_approved_memory_version != job.memory_version
                or outcome.organization_id != job.organization_id
                or outcome.project_id != job.project_id
                or version.organization_id != job.organization_id
                or version.project_id != job.project_id):
            db.close()
            _complete_memory_job(job_id, lease_token, status="reconciliation_required",
                                 error_code="approved_version_scope_mismatch", session_factory=session_factory)
            return
        org_id, project_id, incident_id = outcome.organization_id, outcome.project_id, outcome.incident_id
        confirmed_at = outcome.confirmed_at
        outcome_id = outcome.id
        memory_scope = outcome.memory_scope
        component_id = outcome.component_id
        snapshot = dict(version.snapshot) if isinstance(version.snapshot, dict) else {}
        memory_version = version.version
        source_run_id = version.source_investigation_run_id
        from backend.services.simulation import is_simulation_project
        simulation = is_simulation_project(db, job.organization_id, job.project_id)
    if simulation:
        _complete_memory_job(job_id, lease_token, status="skipped",
                             error_code="simulation_outcome_excluded", session_factory=session_factory)
        return
    if not get_settings().hindsight_api_key:
        _complete_memory_job(job_id, lease_token, status="blocked",
                             error_code="hindsight_not_configured", session_factory=session_factory)
        return
    if snapshot.get("trust_classification") != "confirmed_production_incident_outcome":
        _complete_memory_job(job_id, lease_token, status="skipped",
                             error_code="snapshot_not_eligible", session_factory=session_factory)
        return
    content = (
        f"Confirmed incident: {snapshot.get('incident_title') or snapshot.get('incident_id')}. "
        f"Service: {snapshot.get('component_external_id') or snapshot.get('component_id')}. "
        f"Environment: {snapshot.get('environment', 'unknown')}; region: {snapshot.get('region') or 'unknown'}. "
        f"Root cause: {snapshot.get('root_cause', '')}. "
        f"Remediation: {snapshot.get('remediation', '')}. Outcome: {snapshot.get('outcome', '')}. "
        f"Lessons: {snapshot.get('lessons', '')}"
    )
    try:
        document_id = retain(
            org_id, content, document_id=memory_document_id(outcome_id, memory_version),
            canonical_outcome_id=outcome_id, project_id=project_id,
            incident_id=incident_id, confirmed_at=confirmed_at,
            share_organization_wide=memory_scope == "organization",
            memory_version=memory_version,
            component_id=component_id,
            source_investigation_run_id=source_run_id,
        )
        if not document_id:
            raise ValueError("provider document identifier missing")
    except RuntimeError as exc:
        # Adapter's configured check is stable and contains no credential material.
        code = "hindsight_not_configured" if str(exc) == "Hindsight is not configured" else "provider_error"
        final_status = "blocked" if code == "hindsight_not_configured" else None
    except (httpx.HTTPError, ValueError, KeyError, TypeError):
        code, final_status = "provider_error", None
    else:
        _complete_memory_job(job_id, lease_token, status="succeeded", document_id=str(document_id),
                             session_factory=session_factory)
        return
    if final_status == "blocked":
        _complete_memory_job(job_id, lease_token, status="blocked", error_code=code,
                             session_factory=session_factory)
        return
    with session_factory() as db:
        current = db.scalar(select(MemoryRetentionJob.attempt_count).where(
            MemoryRetentionJob.id == job_id, MemoryRetentionJob.lease_token == lease_token,
            MemoryRetentionJob.status == "leased",
        ))
    if current is None:
        return
    if current >= MEMORY_MAX_ATTEMPTS:
        _complete_memory_job(job_id, lease_token, status="failed", error_code=code,
                             session_factory=session_factory)
        return
    base = min(MEMORY_BACKOFF_CAP_SECONDS, 2 ** min(current, 10) * 3)
    delay = min(MEMORY_BACKOFF_CAP_SECONDS, base + jitter_fn(0, max(1, base * 0.25)))
    _complete_memory_job(
        job_id, lease_token, status="retry_wait", error_code=code,
        available_at=now_fn() + timedelta(seconds=delay), session_factory=session_factory,
    )
def run_worker(*, session_factory=SessionLocal, poll_seconds: float = POLL_SECONDS) -> None:
    prefer_memory = True
    while not _stopping:
        try:
            memory_job = None
            job_id = None
            if prefer_memory:
                with session_factory() as db:
                    memory_job = _claim_one_memory_job(db)
                if memory_job is None:
                    with session_factory() as db:
                        job_id = _claim_one(db)
            else:
                with session_factory() as db:
                    job_id = _claim_one(db)
                if job_id is None:
                    with session_factory() as db:
                        memory_job = _claim_one_memory_job(db)
            prefer_memory = not prefer_memory
            if memory_job is not None:
                process_memory_job(*memory_job, session_factory=session_factory)
            elif job_id is not None:
                process_job(job_id, session_factory=session_factory)
            else:
                time.sleep(poll_seconds)
        except Exception:
            logger.exception("Investigation queue poll failed")
            time.sleep(max(poll_seconds, 1))


def _stop(_signum: int, _frame: object) -> None:
    global _stopping
    _stopping = True


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    run_worker()
