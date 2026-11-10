from typing import Any, Literal

from pydantic import BaseModel, Field

from src.github.schemas import RepositorySelectionRequest
from src.issues.models import Issue
from src.issues.schemas import IssueInput


class AgentRunRequest(RepositorySelectionRequest):
    """Run repository-driven discovery or investigate a supplied issue."""

    issue: IssueInput | None = None
    max_retries: int = Field(default=1, ge=0, le=2)


class AgentRunResponse(BaseModel):
    run_id: str
    status: Literal[
        "awaiting_approval",
        "no_issues",
        "blocked",
        "no_safe_patch",
        "verification_inconclusive",
        "failed",
    ]
    owner: str
    repository: str
    source_commit: str
    issue: Issue | None = None
    diagnosis: str | None = None
    patch: str | None = None
    verification: dict[str, Any] | None = None
    retry_count: int = 0
    candidate_ready: bool = False
    warnings: list[str] = Field(default_factory=list)
    error: str | None = None