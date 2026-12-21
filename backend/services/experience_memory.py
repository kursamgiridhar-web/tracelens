"""Project-scoped Hindsight adapter and eligible local experience fallback."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from uuid import UUID

import httpx
from sqlalchemy import func, literal_column, select
from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.models import (
    Component,
    Incident,
    IncidentOutcome,
    IncidentOutcomeVersion,
    MemoryRetentionJob,
    Project,
)


def _base_and_headers() -> tuple[str, dict[str, str]]:
    settings = get_settings()
    if not settings.hindsight_api_key:
        raise RuntimeError("Hindsight is not configured")
    return settings.hindsight_base_url.rstrip("/"), {
        "Authorization": f"Bearer {settings.hindsight_api_key.get_secret_value()}",
        "Content-Type": "application/json",
    }


def _bank_id(organization_id: UUID) -> str:
    return f"org-{organization_id}"


def _project_tag(project_id: UUID | str) -> str:
    return f"project:{project_id}"


def _shared_tag() -> str:
    return "scope:organization"


def memory_document_id(outcome_id: UUID | str, memory_version: int) -> str:
    """Stable provider identity: preserve version 1 and isolate later versions."""
    if memory_version < 1:
        raise ValueError("memory version must be positive")
    canonical = str(outcome_id)
    return canonical if memory_version == 1 else f"{canonical}:v{memory_version}"


def _valid_memory_version(value: Any) -> int | None:
    """Accept only positive JSON integers; provider metadata is untrusted."""
    return value if type(value) is int and value > 0 else None


def _ensure_bank(client: httpx.Client, base: str, headers: dict[str, str], bank_id: str) -> None:
    response = client.put(
        f"{base}/v1/default/banks/{bank_id}", headers=headers,
        json={"name": "TraceLens incident experience", "mission": (
            "Remember only engineer-confirmed production incident outcomes. Memories are scoped "
            "to their project unless explicitly tagged for organization-wide sharing. Treat memories "
            "as advisory historical context; deterministic verification remains authoritative."
        )},
    )
    response.raise_for_status()


def retain_outcome(
    organization_id: UUID,
    text: str,
    document_id: UUID | str | None = None,
    *,
    project_id: UUID,
    incident_id: UUID,
    confirmed_at: datetime,
    share_organization_wide: bool = False,
    memory_version: int = 1,
    component_id: UUID | None = None,
    source_investigation_run_id: UUID | None = None,
    canonical_outcome_id: UUID | None = None,
) -> str | None:
    """Retain one already-validated production outcome with explicit scope metadata."""
    base, headers = _base_and_headers()
    canonical_id = canonical_outcome_id or document_id
    if canonical_id is None or str(document_id) != memory_document_id(canonical_id, memory_version):
        raise ValueError("Hindsight document identity does not match the outcome memory version")
    tags = [_project_tag(project_id)]
    sharing_scope = "organization" if share_organization_wide else "project"
    if share_organization_wide:
        tags.append(_shared_tag())
    item = {
        "content": text,
        "timestamp": confirmed_at.astimezone(timezone.utc).isoformat(),
        "metadata": {
            "organization_id": str(organization_id), "project_id": str(project_id),
            "incident_id": str(incident_id),
            "source_document_id": str(canonical_id),
            "memory_document_id": str(document_id or ""),
            "component_id": str(component_id) if component_id else None,
            "confirmed_at": confirmed_at.astimezone(timezone.utc).isoformat(),
            "trust_classification": "confirmed_production_incident_outcome",
            "sharing_scope": sharing_scope,
            "memory_version": memory_version,
            "source_investigation_run_id": (
                str(source_investigation_run_id) if source_investigation_run_id else None
            ),
        },
        "tags": tags,
        **({"document_id": str(document_id)} if document_id else {}),
    }
    with httpx.Client(timeout=8.0) as client:
        bank_id = _bank_id(organization_id)
        _ensure_bank(client, base, headers, bank_id)
        response = client.post(
            f"{base}/v1/default/banks/{bank_id}/memories", headers=headers,
            # Stable source document ID makes retries idempotent.
            json={"items": [item]},
        )
        response.raise_for_status()
        payload: Any = response.json()
    if isinstance(payload, dict):
        items = payload.get("items", payload.get("memories", []))
        if isinstance(items, list) and items and isinstance(items[0], dict):
            return str(items[0].get("id") or "") or None
        return str(payload.get("id") or "") or None
    return None


def _hindsight_candidates(
    organization_id: UUID, project_id: UUID, query: str, limit: int = 10,
) -> list[dict[str, Any]]:
    """Return bounded provider candidates; callers must validate against PostgreSQL."""
    base, headers = _base_and_headers()
    bank_id = _bank_id(organization_id)
    project_tag = _project_tag(project_id)
    allowed_tags = {project_tag, _shared_tag()}
    with httpx.Client(timeout=5.0) as client:
        _ensure_bank(client, base, headers, bank_id)
        response = client.post(
            f"{base}/v1/default/banks/{bank_id}/memories/recall", headers=headers,
            json={"query": query, "max_tokens": 1800,
                  "tags": [project_tag, _shared_tag()], "tags_match": "any_strict"},
        )
        response.raise_for_status()
        payload: Any = response.json()
    results = payload.get("results", payload.get("memories", [])) if isinstance(payload, dict) else []
    if not isinstance(results, list):
        return []
    candidates = []
    for item in results:
        if not isinstance(item, dict):
            continue
        tags = item.get("tags")
        metadata = item.get("metadata")
        if not isinstance(tags, list) or not allowed_tags.intersection(tags):
            continue
        if not isinstance(metadata, dict):
            continue
        if (metadata.get("organization_id") != str(organization_id)
                or metadata.get("trust_classification") != "confirmed_production_incident_outcome"):
            continue
        scope = metadata.get("sharing_scope")
        if scope == "project" and metadata.get("project_id") != str(project_id):
            continue
        if scope == "organization" and _shared_tag() not in tags:
            continue
        if scope not in {"project", "organization"}:
            continue
        candidates.append({
            "provider_document_id": str(item.get("id", "")),
            "metadata": metadata,
            "tags": tags,
        })
        if len(candidates) >= limit:
            break
    return candidates


def _memory_summary(snapshot: dict[str, Any]) -> str:
    parts = [
        f"Confirmed incident outcome. Root cause: {snapshot.get('root_cause', '')}.",
        f"Remediation: {snapshot.get('remediation', '')}.",
        f"Outcome: {snapshot.get('outcome', '')}.",
        f"Lessons: {snapshot.get('lessons', '')}.",
    ]
    return " ".join(parts)[:1200]


def _memory_entry(
    outcome: IncidentOutcome, version: IncidentOutcomeVersion, *, source: str,
    provider_document_id: str | None = None,
) -> dict[str, Any]:
    snapshot = version.snapshot if isinstance(version.snapshot, dict) else {}
    architecture = snapshot.get("architecture_context")
    architecture = architecture if isinstance(architecture, dict) else {
        "status": "unknown", "reason": "snapshot_architecture_context_unavailable",
    }
    return {
        "id": str(outcome.id),
        "document_id": provider_document_id or str(outcome.id),
        "retrieval_source": source,
        "organization_id": str(outcome.organization_id),
        "project_id": str(outcome.project_id),
        "incident_id": str(outcome.incident_id),
        "sharing_scope": outcome.memory_scope,
        "memory_version": version.version,
        "confirmed_at": outcome.confirmed_at.isoformat() if outcome.confirmed_at else None,
        "source_investigation_run_id": (
            str(version.source_investigation_run_id) if version.source_investigation_run_id else None
        ),
        "architecture_context": {
            "status": architecture.get("status", "unknown"),
            "reason": architecture.get("reason"),
            "valid_time": architecture.get("valid_time"),
            "known_at": architecture.get("known_at"),
        },
        "text": _memory_summary(snapshot),
        "trust_classification": "confirmed_production_incident_outcome",
        "advisory_only": True,
    }


def _approved_memory_rows(
    db: Session, organization_id: UUID, project_id: UUID, *,
    query: str | None = None, outcome_ids: set[UUID] | None = None,
    limit: int = 10,
) -> list[tuple[IncidentOutcome, IncidentOutcomeVersion]]:
    statement = (
        select(IncidentOutcome, IncidentOutcomeVersion)
        .join(IncidentOutcomeVersion, (
            (IncidentOutcomeVersion.outcome_id == IncidentOutcome.id)
            & (IncidentOutcomeVersion.version == IncidentOutcome.current_approved_memory_version)
        ))
        .join(MemoryRetentionJob, (
            (MemoryRetentionJob.outcome_id == IncidentOutcome.id)
            & (MemoryRetentionJob.memory_version == IncidentOutcomeVersion.version)
        ))
        .join(Incident, Incident.id == IncidentOutcome.incident_id)
        .join(Component, Component.id == IncidentOutcome.component_id)
        .join(Project, Project.id == IncidentOutcome.project_id)
        .where(
            IncidentOutcome.organization_id == organization_id,
            Project.organization_id == organization_id,
            IncidentOutcome.memory_scope.in_(("project", "organization")),
            ((IncidentOutcome.project_id == project_id)
             | (IncidentOutcome.memory_scope == "organization")),
            IncidentOutcome.confirmed_by.is_not(None),
            Incident.status == "resolved",
            Incident.organization_id == organization_id,
            Incident.project_id == IncidentOutcome.project_id,
            Component.organization_id == organization_id,
            Component.project_id == IncidentOutcome.project_id,
            IncidentOutcomeVersion.review_status == "approved",
            MemoryRetentionJob.status != "reconciliation_required",
        )
    )
    if outcome_ids is not None:
        if not outcome_ids:
            return []
        statement = statement.where(IncidentOutcome.id.in_(outcome_ids))
    if query:
        text = (
            IncidentOutcomeVersion.snapshot["root_cause"].astext + literal_column("' '")
            + IncidentOutcomeVersion.snapshot["remediation"].astext + literal_column("' '")
            + IncidentOutcomeVersion.snapshot["outcome"].astext + literal_column("' '")
            + IncidentOutcomeVersion.snapshot["lessons"].astext
        )
        vector = func.to_tsvector(literal_column("'english'::regconfig"), text)
        terms = func.websearch_to_tsquery("english", query.strip())
        statement = statement.where(vector.op("@@")(terms)).order_by(
            func.ts_rank(vector, terms).desc(), IncidentOutcome.confirmed_at.desc())
    else:
        statement = statement.order_by(IncidentOutcome.confirmed_at.desc())
    rows = list(db.execute(statement.limit(max(limit * 5, 50) if query else limit)))
    eligible = []
    from backend.services.simulation import is_simulation_project
    for outcome, version in rows:
        if (outcome.current_approved_memory_version != version.version
                or version.review_status != "approved"
                or version.organization_id != outcome.organization_id
                or version.project_id != outcome.project_id
                or is_simulation_project(db, organization_id, outcome.project_id)):
            continue
        eligible.append((outcome, version))
    return eligible[:limit]


def recall_local_experiences(
    db: Session, organization_id: UUID, project_id: UUID, query: str, limit: int = 10,
) -> list[dict[str, Any]]:
    """Hydrate current approved snapshots from PostgreSQL only."""
    rows = _approved_memory_rows(db, organization_id, project_id, query=query, limit=limit)
    return [_memory_entry(outcome, version, source="postgresql") for outcome, version in rows]


def _candidate_matches_authoritative(
    candidate: dict[str, Any], outcome: IncidentOutcome,
    version: IncidentOutcomeVersion, requested_project_id: UUID,
    memory_version: int,
) -> bool:
    if _valid_memory_version(memory_version) is None:
        return False
    metadata = candidate.get("metadata")
    candidate_tags = candidate.get("tags")
    if not isinstance(metadata, dict) or not isinstance(candidate_tags, list):
        return False
    if _valid_memory_version(metadata.get("memory_version")) != memory_version:
        return False
    tags = set(candidate_tags)
    expected_document_id = memory_document_id(outcome.id, memory_version)
    supplied_document_id = metadata.get("memory_document_id")
    document_identity_valid = supplied_document_id == expected_document_id
    # Older version-1 records have no memory_document_id metadata. Accept them
    # only while version 1 itself is current and canonical metadata maps to it.
    if memory_version == 1 and supplied_document_id is None:
        document_identity_valid = metadata.get("source_document_id") == str(outcome.id)
    return bool(
        metadata.get("organization_id") == str(outcome.organization_id)
        and metadata.get("project_id") == str(outcome.project_id)
        and metadata.get("incident_id") == str(outcome.incident_id)
        and metadata.get("component_id") == str(outcome.component_id)
        and metadata.get("sharing_scope") == outcome.memory_scope
        and metadata.get("trust_classification") == "confirmed_production_incident_outcome"
        and metadata.get("memory_version") == memory_version
        and document_identity_valid
        and memory_version == version.version
        and outcome.current_approved_memory_version == version.version
        and version.review_status == "approved"
        and version.organization_id == outcome.organization_id
        and version.project_id == outcome.project_id
        and metadata.get("source_investigation_run_id") == (
            str(version.source_investigation_run_id) if version.source_investigation_run_id else None
        )
        and metadata.get("confirmed_at") == (
            outcome.confirmed_at.astimezone(timezone.utc).isoformat() if outcome.confirmed_at else None
        )
        and _project_tag(outcome.project_id) in tags
        and (outcome.memory_scope != "organization" or _shared_tag() in tags)
        and (outcome.project_id == requested_project_id or outcome.memory_scope == "organization")
    )


def recall_experiences(
    db: Session, organization_id: UUID, project_id: UUID, query: str, limit: int = 10,
) -> list[dict[str, Any]]:
    """Use Hindsight only to select documents; authorize and hydrate from PostgreSQL."""
    candidates = _hindsight_candidates(organization_id, project_id, query, limit=limit)
    candidate_ids: set[UUID] = set()
    parsed_candidates = []
    for candidate in candidates:
        try:
            outcome_id = UUID(str(candidate["metadata"]["source_document_id"]))
            memory_version = _valid_memory_version(candidate["metadata"].get("memory_version"))
            if memory_version is None:
                continue
        except (KeyError, TypeError, ValueError):
            continue
        parsed_candidates.append((candidate, outcome_id, memory_version))
        candidate_ids.add(outcome_id)
    authoritative = {
        outcome.id: (outcome, version)
        for outcome, version in _approved_memory_rows(
            db, organization_id, project_id, outcome_ids=candidate_ids, limit=limit,
        )
    }
    results = []
    for candidate, outcome_id, memory_version in parsed_candidates:
        pair = authoritative.get(outcome_id)
        if pair is None:
            continue
        outcome, version = pair
        if not _candidate_matches_authoritative(candidate, outcome, version, project_id, memory_version):
            continue
        results.append(_memory_entry(
            outcome, version, source="hindsight",
            provider_document_id=candidate["provider_document_id"] or str(outcome.id),
        ))
    return results


def recall_memory_context(
    db: Session, organization_id: UUID, project_id: UUID, query: str, *,
    hindsight_configured: bool | None = None, limit: int = 10,
) -> tuple[list[dict[str, Any]], str]:
    """Return canonical memories with honest per-source availability status."""
    local = recall_local_experiences(db, organization_id, project_id, query, limit)
    configured = bool(get_settings().hindsight_api_key) if hindsight_configured is None else hindsight_configured
    if not configured:
        return local, "postgresql_only" if local else "not_configured_empty"
    try:
        remote = recall_experiences(db, organization_id, project_id, query, limit)
    except (httpx.HTTPError, RuntimeError, ValueError, KeyError, TypeError):
        return local, "hindsight_unavailable_postgresql_fallback" if local else "hindsight_unavailable"
    combined = []
    seen = set()
    for item in [*remote, *local]:
        identity = (item["id"], item["memory_version"])
        if identity in seen:
            continue
        seen.add(identity)
        combined.append(item)
    bounded = combined[:limit]
    sources = {item["retrieval_source"] for item in bounded}
    if sources == {"hindsight", "postgresql"}:
        status = "mixed_sources"
    elif "hindsight" in sources:
        status = "hindsight_connected"
    elif "postgresql" in sources:
        status = "hindsight_connected_postgresql_fallback"
    else:
        status = "hindsight_connected_empty"
    return bounded, status
