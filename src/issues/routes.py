"""API routes for repository issue detection and localization."""

import logging

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from src.analysis.service import analyze_repository
from src.auth.dependencies import get_current_user, get_db
from src.github.schemas import RepositorySelectionRequest
from src.issues.localization import localize_issue
from src.issues.models import IssueDetectionResult
from src.issues.schemas import IssueInput, IssueLocalization
from src.issues.service import detect_repository_issues
from src.models.user import User
from src.repository.workspace import get_latest_workspace


logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/issues",
    tags=["Issue Detection"],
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

    workspace = get_latest_workspace(
        db=db,
        user_id=current_user.id,
        owner=selection.owner,
        repository=selection.repository,
    )

    try:
        analysis_result = analyze_repository(workspace)
        return detect_repository_issues(analysis_result)

    except Exception:
        logger.exception(
            "Repository issue detection failed for %s/%s",
            workspace.repository.owner,
            workspace.repository.repository,
        )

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

    workspace = get_latest_workspace(
        db=db,
        user_id=current_user.id,
        owner=selection.owner,
        repository=selection.repository,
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
        logger.exception(
            "Issue localization failed for %s/%s",
            workspace.repository.owner,
            workspace.repository.repository,
        )

        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Issue localization failed.",
        ) from None