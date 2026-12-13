"""API contracts for the autonomous repair workflow."""

from typing import Any, Literal

from pydantic import BaseModel, Field, StrictBool

from src.github.schemas import RepositorySelectionRequest
from src.issues.models import Issue
from src.issues.schemas import IssueInput


class AgentRunRequest(RepositorySelectionRequest):
    """Start local repository intelligence."""

    issue: IssueInput | None = None

    max_retries: int = Field(
        default=0,
        ge=0,
        le=2,
    )


class AgentAuthorizationRequest(RepositorySelectionRequest):
    """Explicit approval for external AI processing."""

    challenge_id: str = Field(
        min_length=1,
        max_length=128,
    )

    approved: StrictBool


class AuthorizationSourceFile(BaseModel):

    file_path: str
    line_start: int
    line_end: int
    relationship: str
    source_sha256: str
    truncated: bool


class AuthorizationSourceExcerpt(BaseModel):

    file_path: str
    line_start: int
    line_end: int
    content: str


class CloudAuthorizationPreview(BaseModel):

    challenge_id: str
    workspace_id: str

    repository: dict[str, Any]
    source_commit: str

    issue_id: str
    context_sha256: str

    provider: Literal["groq"]
    model: Literal["openai/gpt-oss-120b"]

    purposes: list[str]

    expires_at: float
    total_characters: int

    files: list[AuthorizationSourceFile]

    source_excerpts: list[AuthorizationSourceExcerpt]

    issue_metadata: dict[str, Any]

    warnings: list[str] = Field(
        default_factory=list
    )

    expansion_round: int = Field(
        default=0,
        ge=0,
        le=2,
    )

    expanded_files: list[str] = Field(
        default_factory=list
    )


class AgentRunResponse(BaseModel):

    run_id: str

    status: Literal[
        "awaiting_cloud_authorization",
        "patch_applied",
        "awaiting_approval",
        "no_issues",
        "blocked",
        "no_safe_patch",
        "verification_inconclusive",
        "diagnosis_inconclusive",
        "failed",
    ]

    owner: str
    repository: str
    source_commit: str

    issue: Issue | None = None
    diagnosis: str | None = None

    patch: str | None = None

    candidate_path: str | None = None

    authorization_preview: (
        CloudAuthorizationPreview | None
    ) = None

    verification: dict[str, Any] | None = None

    retry_count: int = 0

    candidate_ready: bool = False

    warnings: list[str] = Field(
        default_factory=list
    )

    error: str | None = None
    expansion_round: int = Field(
        default=0,
        ge=0,
        le=2,
    )

    expanded_files: list[str] = Field(
        default_factory=list
    )

    rejected_context_files: list[str] = Field(
        default_factory=list
    )

    diagnosis_status: str | None = None
