
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from src.analysis.service import analyze_repository
from src.auth.dependencies import get_current_user, get_db
from src.issues.localization import localize_issue
from src.issues.models import IssueDetectionResult
from src.issues.schemas import IssueInput, IssueLocalization
from src.issues.service import detect_repository_issues
from src.models.repository import RepositoryRef, RepositoryWorkspace
from src.models.repository_record import RepositoryRecord
from src.models.repository_version import RepositoryVersion
from src.models.user import User
from src.github.schemas import RepositorySelectionRequest


router = APIRouter(
    prefix="/issues",
    tags=["Issue Detection"],
)


def _get_workspace(
    selection: RepositorySelectionRequest,
    current_user: User,
    db: Session,
) -> RepositoryWorkspace:
    repository = RepositoryRef(
        provider="github",
        owner=selection.owner,
        repository=selection.repository,
    )

    repository_record = db.scalar(
        select(RepositoryRecord).where(
            RepositoryRecord.user_id == current_user.id,
            RepositoryRecord.provider == repository.provider,
            RepositoryRecord.owner == repository.owner,
            RepositoryRecord.repository == repository.repository,
        )
    )

    if repository_record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Repository has not been acquired yet.",
        )

    repository_version = db.scalar(
        select(RepositoryVersion)
        .where(
            RepositoryVersion.repository_id == repository_record.id,
        )
        .order_by(RepositoryVersion.acquired_at.desc())
    )

    if repository_version is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No acquired repository version was found.",
        )

    workspace_path = Path(repository_version.workspace_path)

    if not workspace_path.is_dir():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=(
                "The acquired workspace no longer exists. "
                "Acquire the repository again."
            ),
        )

    return RepositoryWorkspace(
        workspace_id=repository_version.workspace_id,
        repository=repository,
        workspace_path=workspace_path,
        commit_sha=repository_version.commit_sha,
    )


@router.post(
    "/repository",
    response_model=IssueDetectionResult,
)
def detect_repository_issues_endpoint(
    selection: RepositorySelectionRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Detect issues from static repository analysis."""

    workspace = _get_workspace(
        selection=selection,
        current_user=current_user,
        db=db,
    )

    try:
        analysis_result = analyze_repository(workspace)
        return detect_repository_issues(analysis_result)

    except Exception:
        # Keep internal exception details out of the API response.
        # FastAPI/server logging should retain the diagnostic traceback.
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Repository issue detection failed.",
        ) from None


@router.post(
    "/localize",
    response_model=IssueLocalization,
)
def localize_supplied_issue(
    selection: RepositorySelectionRequest,
    issue: IssueInput,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Find repository files and symbols relevant to a supplied issue."""

    workspace = _get_workspace(
        selection=selection,
        current_user=current_user,
        db=db,
    )

    try:
        return localize_issue(
            issue=issue,
            workspace=workspace,
        )

    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    except Exception:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Issue localization failed.",
        ) from None
