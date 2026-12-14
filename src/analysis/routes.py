"""API routes for repository analysis."""

import logging

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from src.analysis.models import AnalysisResult
from src.analysis.service import analyze_repository
from src.auth.dependencies import get_current_user, get_db
from src.github.schemas import RepositorySelectionRequest
from src.models.user import User
from src.repository.workspace import get_latest_workspace


logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/analysis",
    tags=["Analysis"],
)


@router.post(
    "/repository",
    response_model=AnalysisResult,
)
def analyze_selected_repository(
    selection: RepositorySelectionRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Analyze the latest authorized, managed repository workspace."""

    workspace = get_latest_workspace(
        db=db,
        user_id=current_user.id,
        owner=selection.owner,
        repository=selection.repository,
    )

    try:
        return analyze_repository(workspace)

    except Exception:
        logger.exception(
            "Repository analysis failed for %s/%s",
            workspace.repository.owner,
            workspace.repository.repository,
        )

        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Repository analysis failed. Check the server logs.",
        ) from None