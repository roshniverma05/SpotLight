"""API endpoint for the autonomous repair workflow."""

import logging

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from src.agents.schemas import AgentRunRequest, AgentRunResponse
from src.auth.dependencies import get_current_user, get_db
from src.graph import run_agent_workflow
from src.models.user import User
from src.repository.workspace import get_latest_workspace

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/agents",
    tags=["Autonomous Workflow"],
)


@router.post("/run", response_model=AgentRunResponse)
def run_autonomous_workflow(
    request: AgentRunRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Prepare a verified candidate for human review."""

    workspace = get_latest_workspace(
        db=db,
        user_id=current_user.id,
        owner=request.owner,
        repository=request.repository,
    )

    try:
        result = run_agent_workflow(
            workspace,
            user_id=str(current_user.id),
            supplied_issue=request.issue,
            max_retries=request.max_retries,
        )

    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from None

    except Exception as exc:
        logger.exception("Autonomous workflow failed")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Workflow failed ({type(exc).__name__}).",
        ) from None

    return AgentRunResponse(
        run_id=result.get("run_id", ""),
        status=result.get("status", "failed"),
        owner=workspace.repository.owner,
        repository=workspace.repository.repository,
        source_commit=workspace.commit_sha,
        issue=result.get("selected_issue"),
        diagnosis=result.get("diagnosis"),
        patch=result.get("patch"),
        verification=result.get("verification"),
        retry_count=result.get("retry_count", 0),
        candidate_ready=(
            result.get("status") == "awaiting_approval"
        ),
        warnings=result.get("warnings", []),
        error=result.get("error"),
    )