"""Authenticated API for two-phase autonomous repository repair."""

import logging

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Response,
    status,
)

from sqlalchemy.orm import Session

from src.agents.schemas import (
    AgentRunRequest,
    AgentRunResponse,
    AgentAuthorizationRequest,
)

from src.agents.workflow import (
    run_agent_workflow,
    resume_agent_workflow,
)

from src.agents.authorization import (
    CloudAuthorizationError,
)

from src.auth.dependencies import (
    get_current_user,
    get_db,
)

from src.models.user import User
from src.repository.workspace import get_latest_workspace


logger = logging.getLogger(__name__)


router = APIRouter(
    prefix="/agents",
    tags=["Autonomous Workflow"],
)


def _build_response(
    workspace,
    result: dict,
) -> AgentRunResponse:

    return AgentRunResponse(
        run_id=result.get("run_id", ""),
        status=result.get("status", "failed"),

        owner=workspace.repository.owner,

        repository=workspace.repository.repository,

        source_commit=workspace.commit_sha,

        issue=result.get("selected_issue"),

        diagnosis=result.get("diagnosis"),

        patch=result.get("patch"),

        candidate_path=result.get("candidate_path"),

        authorization_preview=result.get(
            "authorization_preview"
        ),

        verification=result.get("verification"),


        expansion_round=result.get(
            "expansion_round", 0
        ),

        expanded_files=result.get(
            "expanded_files", []
        ),

        rejected_context_files=result.get(
            "rejected_context_files", []
        ),

        diagnosis_status=getattr(
            result.get("diagnosis_result"),
            "status",
            None,
        ),

        retry_count=result.get("retry_count", 0),

        candidate_ready=(
            result.get("status") == "awaiting_approval"
        ),

        warnings=result.get("warnings", []),

        error=result.get("error"),
    )


@router.post(
    "/run",
    response_model=AgentRunResponse,
)
def run_autonomous_workflow(
    request: AgentRunRequest,
    response: Response,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Analyze locally without transmitting source to Groq."""

    response.headers["Cache-Control"] = "no-store"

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

        return _build_response(
            workspace,
            result,
        )

    except CloudAuthorizationError:

        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "Unable to prepare cloud authorization. "
                "Please start a new run later."
            ),
        ) from None

    except ValueError as exc:

        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from None

    except Exception as exc:

        logger.exception(
            "Local repository workflow failed"
        )

        raise HTTPException(
            status_code=(
                status.HTTP_500_INTERNAL_SERVER_ERROR
            ),
            detail=(
                f"Workflow failed "
                f"({type(exc).__name__})."
            ),
        ) from None


@router.post(
    "/authorize",
    response_model=AgentRunResponse,
)
def authorize_autonomous_workflow(
    request: AgentAuthorizationRequest,
    response: Response,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Approve cloud processing and resume autonomous repair."""

    response.headers["Cache-Control"] = "no-store"

    if request.approved is not True:

        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "Explicit approval is required "
                "for cloud processing."
            ),
        )

    workspace = get_latest_workspace(
        db=db,
        user_id=current_user.id,
        owner=request.owner,
        repository=request.repository,
    )

    try:

        result = resume_agent_workflow(
            workspace,
            user_id=str(current_user.id),
            challenge_id=request.challenge_id,
            approved=request.approved,
        )

        return _build_response(
            workspace,
            result,
        )

    except CloudAuthorizationError:

        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "Authorization is invalid, expired, "
                "already consumed or does not match "
                "the current repository workspace."
            ),
        ) from None

    except ValueError:

        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "Repository context is no longer valid. "
                "Start a new analysis run."
            ),
        ) from None

    except Exception as exc:

        logger.exception(
            "Authorized repair workflow failed"
        )

        raise HTTPException(
            status_code=(
                status.HTTP_500_INTERNAL_SERVER_ERROR
            ),
            detail=(
                f"Repair workflow failed "
                f"({type(exc).__name__})."
            ),
        ) from None