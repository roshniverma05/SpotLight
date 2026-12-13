"""Shared state for the autonomous DevSecOps workflow."""

from typing import Any, TypedDict

from src.analysis.models import AnalysisResult

from src.issues.models import Issue, IssueDetectionResult
from src.issues.schemas import IssueInput, IssueLocalization
from src.issues.correlation import CorrelatedIssue
from src.issues.graph_localization import GraphLocalizationResult

from src.models.repository import RepositoryWorkspace

from src.intelligence.pipeline import RepositoryIntelligenceResult
from src.intelligence.context import RepositoryContext

from src.agents.request_manager import CloudAuthorization
from src.agents.diagnosis import DiagnosisExecutionResult
from src.agents.patch_generator import PatchGenerationResult


class AgentState(TypedDict, total=False):

    # Run identity and repository ownership
    run_id: str
    user_id: str
    workspace: RepositoryWorkspace
    supplied_issue: IssueInput | None

    # Existing API compatibility
    analysis_result: AnalysisResult | None
    issue_result: IssueDetectionResult | None
    selected_issue: Issue | None
    localization: IssueLocalization | None

    # Advanced repository intelligence
    intelligence_result: RepositoryIntelligenceResult
    correlated_issue: CorrelatedIssue
    graph_localization: GraphLocalizationResult

    # Repository context and cloud authorization
    repository_context: RepositoryContext
    cloud_authorization: CloudAuthorization | None
    context_sha256: str

    # Structured AI execution
    diagnosis_result: DiagnosisExecutionResult
    patch_generation_result: PatchGenerationResult

    # API-compatible repair outputs
    diagnosis: str
    patch: str
    candidate_path: str

    # Source integrity
    source_hashes: dict[str, str]
    changed_files: list[str]

    # Verification and future repair iterations
    verification: dict[str, Any]
    verification_feedback: str
    retry_count: int
    max_retries: int

    # Execution tracking
    status: str
    warnings: list[str]
    error: str | None
    expansion_round: int
    expanded_files: list[str]
    rejected_context_files: list[str]
