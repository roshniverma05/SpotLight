
"""Retrieve an acquired repository workspace owned by the current user."""

from pathlib import Path
from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from src.models.repository import RepositoryRef, RepositoryWorkspace
from src.models.repository_record import RepositoryRecord
from src.models.repository_version import RepositoryVersion


def get_latest_workspace(
    db: Session,
    user_id: UUID,
    owner: str,
    repository: str,
) -> RepositoryWorkspace:
    """Return the latest existing workspace for this user's GitHub repository.

    Repository ownership is checked in the database query before a workspace
    version can be returned.
    """
    statement = (
        select(RepositoryRecord, RepositoryVersion)
        .join(
            RepositoryVersion,
            RepositoryVersion.repository_id == RepositoryRecord.id,
        )
        .where(
            RepositoryRecord.user_id == user_id,
            RepositoryRecord.provider == "github",
            RepositoryRecord.owner == owner,
            RepositoryRecord.repository == repository,
        )
        .order_by(RepositoryVersion.acquired_at.desc())
        .limit(1)
    )

    row = db.execute(statement).first()

    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No acquired workspace exists for this repository.",
        )

    repository_record, version = row
    workspace_path = Path(version.workspace_path).resolve()

    if not workspace_path.is_dir():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="The acquired repository workspace is no longer available.",
        )

    return RepositoryWorkspace(
        workspace_id=version.workspace_id,
        repository=RepositoryRef(
            provider="github",
            owner=repository_record.owner,
            repository=repository_record.repository,
        ),
        workspace_path=workspace_path,
        commit_sha=version.commit_sha,
    )
