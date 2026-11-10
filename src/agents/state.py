"""Shared state for the LangGraph repair workflow."""

from typing import Any, TypedDict

from src.analysis.models import AnalysisResult
from src.issues.models import Issue, IssueDetectionResult
from src.issues.schemas import IssueInput, IssueLocalization
from src.models.repository import RepositoryWorkspace


class AgentState(TypedDict, total=False):
    run_id: str
    user_id: str
    workspace: RepositoryWorkspace
    supplied_issue: IssueInput | None

    analysis_result: AnalysisResult | None
    issue_result: IssueDetectionResult | None
    selected_issue: Issue | None
    localization: IssueLocalization | None

    diagnosis: str
    patch: str
    candidate_path: str

    verification: dict[str, Any]
    verification_feedback: str

    retry_count: int
    max_retries: int
    status: str
    warnings: list[str]
    error: str | None
