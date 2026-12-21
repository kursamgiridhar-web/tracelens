"""Organization and project authorization helpers.

Every user needs an explicit, project-scoped membership. Organization roles do not
implicitly grant project access.
"""

from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.models import Project, ProjectMembership, User

ROLE_LEVEL = {"viewer": 1, "engineer": 2, "project_admin": 3}


def project_role(db: Session, user: User, project_id: UUID) -> str:
    project = db.scalar(select(Project.id).where(
        Project.id == project_id, Project.organization_id == user.organization_id,
    ))
    if project is None:
        raise HTTPException(status_code=404, detail="Project not found")
    role = db.scalar(select(ProjectMembership.role).where(
        ProjectMembership.organization_id == user.organization_id,
        ProjectMembership.project_id == project_id,
        ProjectMembership.user_id == user.id,
    ))
    if role is None:
        raise HTTPException(status_code=404, detail="Project not found")
    return role


def require_project_role(db: Session, user: User, project_id: UUID, minimum: str = "viewer") -> str:
    role = project_role(db, user, project_id)
    if ROLE_LEVEL[role] < ROLE_LEVEL[minimum]:
        raise HTTPException(status_code=403, detail="Insufficient project role")
    return role


def visible_project_ids(db: Session, user: User) -> list[UUID]:
    return list(db.scalars(select(ProjectMembership.project_id).where(
        ProjectMembership.organization_id == user.organization_id,
        ProjectMembership.user_id == user.id,
    )))
