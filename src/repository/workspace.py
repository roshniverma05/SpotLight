from uuid import UUID

from fastapi import HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from src.models.repository import RepositoryRef, RepositoryWorkspace
from src.models.repository_record import RepositoryRecord
from src.models.repository_version import RepositoryVersion
from src.repository.paths import resolve_managed_workspace
from src.repository.integrity import (
    WorkspaceIntegrityError,
    validate_workspace_integrity,
)


def get_latest_workspace(
    db: Session,
    user_id: UUID,
    owner: str,
    repository: str,
) -> RepositoryWorkspace:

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

    record, version = row

    try:
        workspace_path = resolve_managed_workspace(
            version.workspace_path
        )

        workspace_path = validate_workspace_integrity(
            workspace_path,
            version.commit_sha,
        )

    except WorkspaceIntegrityError:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "Repository workspace integrity check failed. "
                "Please reacquire the repository."
            ),
        ) from None

    except (OSError, RuntimeError, ValueError):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="The acquired repository workspace is unavailable.",
        ) from None

    return RepositoryWorkspace(
        workspace_id=version.workspace_id,
        repository=RepositoryRef(
            provider="github",
            owner=record.owner,
            repository=record.repository,
        ),
        workspace_path=workspace_path,
        commit_sha=version.commit_sha,
    )