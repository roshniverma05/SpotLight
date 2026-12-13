
"""Unified repository intelligence orchestration."""

import logging
import time

from typing import Literal

from pydantic import BaseModel, Field

from src.analysis.models import Finding
from src.analysis.service import analyze_repository

from src.intelligence.models import RepositoryIndex

from src.intelligence.indexer import (
    build_repository_index,
)

from src.intelligence.graph import (
    RepositoryGraph,
    build_repository_graph,
)

from src.intelligence.dataflow import (
    run_dataflow_analysis,
)

from src.issues.correlation import (
    CorrelatedIssue,
    correlate_findings,
)

from src.issues.graph_localization import (
    GraphLocalizationResult,
    localize_correlated_issue,
)


logger = logging.getLogger(__name__)

MAX_LOCALIZED_ISSUES = 100


class StageExecution(BaseModel):
    """Execution status of an intelligence stage."""

    stage: str

    status: Literal[
        "completed",
        "partial",
        "failed",
        "skipped",
    ]

    duration_seconds: float = 0

    details: dict[str, int | float | str] = Field(
        default_factory=dict
    )


class IntelligenceSummary(BaseModel):

    indexed_files: int = 0
    indexed_symbols: int = 0

    graph_nodes: int = 0
    graph_edges: int = 0

    resolved_calls: int = 0
    unresolved_calls: int = 0

    resolved_imports: int = 0
    unresolved_imports: int = 0

    static_findings: int = 0
    dataflow_findings: int = 0

    total_findings: int = 0
    total_issues: int = 0
    grouped_findings: int = 0
    localized_issues: int = 0

    severity_distribution: dict[str, int] = Field(
        default_factory=dict
    )

    priority_distribution: dict[str, int] = Field(
        default_factory=dict
    )


class RepositoryIntelligenceResult(BaseModel):
    """Unified output for downstream autonomous agents."""

    status: Literal[
        "completed",
        "partial",
        "failed",
    ] = "completed"

    findings: list[Finding] = Field(
        default_factory=list
    )

    issues: list[CorrelatedIssue] = Field(
        default_factory=list
    )

    localizations: list[GraphLocalizationResult] = Field(
        default_factory=list
    )

    repository_index: RepositoryIndex | None = None

    summary: IntelligenceSummary = Field(
        default_factory=IntelligenceSummary
    )

    stages: list[StageExecution] = Field(
        default_factory=list
    )

    warnings: list[str] = Field(
        default_factory=list
    )

    duration_seconds: float = 0


def _elapsed(started: float) -> float:

    return round(
        time.monotonic() - started,
        3,
    )


def _distribution(values: list[str]) -> dict[str, int]:

    counts = {}

    for value in values:

        counts[value] = (
            counts.get(value, 0) + 1
        )

    return counts


def _record_stage(
    result: RepositoryIntelligenceResult,
    stage: str,
    status: str,
    started: float,
    details: dict | None = None,
):

    execution = StageExecution(
        stage=stage,
        status=status,
        duration_seconds=_elapsed(started),
        details=details or {},
    )

    result.stages.append(execution)

    logger.info(
        "Intelligence stage: "
        "stage=%s status=%s duration=%.3fs",
        stage,
        status,
        execution.duration_seconds,
    )


def _add_warnings(
    result: RepositoryIntelligenceResult,
    stage: str,
    warnings: list[str],
):

    result.warnings.extend(
        f"[{stage}] {warning}"
        for warning in warnings
    )


def _record_failure(
    result: RepositoryIntelligenceResult,
    stage: str,
    started: float,
    error: Exception,
):

    # Avoid copying arbitrary exception contents
    # into downstream AI context.

    error_type = type(error).__name__

    result.warnings.append(
        f"[{stage}] Stage failed: {error_type}"
    )

    _record_stage(
        result,
        stage,
        "failed",
        started,
        {"error_type": error_type},
    )

    logger.error(
        "Intelligence stage failed: "
        "stage=%s error_type=%s",
        stage,
        error_type,
    )


def _run_static_analysis(
    workspace,
    result: RepositoryIntelligenceResult,
):

    started = time.monotonic()

    try:

        analysis = analyze_repository(workspace)

        result.findings.extend(
            analysis.findings
        )

        result.summary.static_findings = len(
            analysis.findings
        )

        _add_warnings(
            result,
            "static_analysis",
            analysis.warnings,
        )

        _record_stage(
            result,
            "static_analysis",
            "partial" if analysis.warnings else "completed",
            started,
            {
                "findings": len(analysis.findings),
                "warnings": len(analysis.warnings),
            },
        )

    except Exception as error:

        _record_failure(
            result,
            "static_analysis",
            started,
            error,
        )


def _run_repository_indexing(
    workspace,
    result: RepositoryIntelligenceResult,
) -> RepositoryIndex | None:

    started = time.monotonic()

    try:

        index = build_repository_index(
            workspace
        )

        result.repository_index = index

        result.summary.indexed_files = (
            index.indexed_files
        )

        result.summary.indexed_symbols = (
            index.symbol_count
        )

        _add_warnings(
            result,
            "repository_indexing",
            index.warnings,
        )

        _record_stage(
            result,
            "repository_indexing",
            "partial" if index.skipped_files else "completed",
            started,
            {
                "indexed_files": index.indexed_files,
                "skipped_files": index.skipped_files,
                "symbols": index.symbol_count,
                "imports": index.import_count,
                "calls": index.call_count,
            },
        )

        return index

    except Exception as error:

        _record_failure(
            result,
            "repository_indexing",
            started,
            error,
        )

        return None


def _run_graph_construction(
    index: RepositoryIndex | None,
    result: RepositoryIntelligenceResult,
) -> RepositoryGraph | None:

    started = time.monotonic()

    if index is None:

        _record_stage(
            result,
            "graph_construction",
            "skipped",
            started,
            {"reason": "Repository index unavailable"},
        )

        return None

    try:

        graph = build_repository_graph(
            index
        )

        result.summary.graph_nodes = (
            graph.graph.number_of_nodes()
        )

        result.summary.graph_edges = (
            graph.graph.number_of_edges()
        )

        result.summary.resolved_calls = (
            graph.resolved_calls
        )

        result.summary.unresolved_calls = len(
            graph.unresolved_calls
        )

        result.summary.resolved_imports = (
            graph.resolved_imports
        )

        result.summary.unresolved_imports = len(
            graph.unresolved_imports
        )

        _add_warnings(
            result,
            "graph_construction",
            graph.warnings,
        )

        _record_stage(
            result,
            "graph_construction",
            "completed",
            started,
            {
                "nodes": result.summary.graph_nodes,
                "edges": result.summary.graph_edges,
                "resolved_calls": graph.resolved_calls,
                "unresolved_calls": len(
                    graph.unresolved_calls
                ),
            },
        )

        return graph

    except Exception as error:

        _record_failure(
            result,
            "graph_construction",
            started,
            error,
        )

        return None


def _run_dataflow(
    workspace,
    index: RepositoryIndex | None,
    graph: RepositoryGraph | None,
    result: RepositoryIntelligenceResult,
):

    started = time.monotonic()

    if index is None or graph is None:

        _record_stage(
            result,
            "dataflow_analysis",
            "skipped",
            started,
            {"reason": "Required intelligence unavailable"},
        )

        return

    try:

        dataflow = run_dataflow_analysis(
            workspace,
            index,
            graph,
        )

        result.findings.extend(
            dataflow.findings
        )

        result.summary.dataflow_findings = len(
            dataflow.findings
        )

        _add_warnings(
            result,
            "dataflow_analysis",
            dataflow.warnings,
        )

        budget_exhausted = any(
            "budget exhausted" in warning.lower()
            or "limit reached" in warning.lower()
            or "indexing skipped" in warning.lower()
            for warning in dataflow.warnings
        )

        _record_stage(
            result,
            "dataflow_analysis",
            "partial" if budget_exhausted else "completed",
            started,
            {
                "findings": len(dataflow.findings),
                "function_evaluations": (
                    dataflow.analyzed_functions
                ),
                "analysis_steps": dataflow.analysis_steps,
            },
        )

    except Exception as error:

        _record_failure(
            result,
            "dataflow_analysis",
            started,
            error,
        )


def _run_correlation(
    result: RepositoryIntelligenceResult,
) -> bool:

    started = time.monotonic()

    try:

        correlation = correlate_findings(
            result.findings
        )

        result.issues = correlation.issues

        result.summary.total_issues = (
            correlation.total_issues
        )

        result.summary.grouped_findings = (
            correlation.grouped_findings
        )

        _add_warnings(
            result,
            "issue_correlation",
            correlation.warnings,
        )

        _record_stage(
            result,
            "issue_correlation",
            "completed",
            started,
            {
                "input_findings": len(result.findings),
                "issues": correlation.total_issues,
                "grouped_findings": (
                    correlation.grouped_findings
                ),
            },
        )

        return True

    except Exception as error:

        _record_failure(
            result,
            "issue_correlation",
            started,
            error,
        )

        return False


def _run_localization(
    index: RepositoryIndex | None,
    graph: RepositoryGraph | None,
    result: RepositoryIntelligenceResult,
    correlation_completed: bool,
):

    started = time.monotonic()

    if not correlation_completed:

        _record_stage(
            result,
            "issue_localization",
            "skipped",
            started,
            {"reason": "Issue correlation unavailable"},
        )

        return

    # Preserve scanner source locations even when
    # repository intelligence is partially unavailable.

    effective_index = (
        index
        if index is not None
        else RepositoryIndex()
    )

    effective_graph = (
        graph
        if graph is not None
        else RepositoryGraph()
    )

    failed_localizations = 0

    selected_issues = result.issues[
        :MAX_LOCALIZED_ISSUES
    ]

    for issue in selected_issues:

        try:

            localization = localize_correlated_issue(
                issue,
                effective_index,
                effective_graph,
            )

            result.localizations.append(
                localization
            )

        except Exception as error:

            failed_localizations += 1

            result.warnings.append(
                "[issue_localization] "
                f"Issue {issue.issue_id}: "
                f"{type(error).__name__}"
            )

    omitted = (
        len(result.issues)
        - len(selected_issues)
    )

    if omitted:

        result.warnings.append(
            "[issue_localization] "
            f"{omitted} lower-ranked issues were "
            "not localized because of the issue limit."
        )

    result.summary.localized_issues = len(
        result.localizations
    )

    status = "completed"

    if (
        omitted
        or failed_localizations
        or index is None
        or graph is None
    ):

        status = "partial"

    if (
        selected_issues
        and failed_localizations == len(selected_issues)
    ):

        status = "failed"

    _record_stage(
        result,
        "issue_localization",
        status,
        started,
        {
            "localized_issues": len(result.localizations),
            "failed_localizations": failed_localizations,
            "omitted_issues": omitted,
        },
    )


def _finalize(
    result: RepositoryIntelligenceResult,
    started: float,
):

    result.summary.total_findings = len(
        result.findings
    )

    result.summary.severity_distribution = (
        _distribution([
            issue.severity
            for issue in result.issues
        ])
    )

    result.summary.priority_distribution = (
        _distribution([
            issue.priority
            for issue in result.issues
        ])
    )

    stages = {
        stage.stage: stage.status
        for stage in result.stages
    }

    if (
        stages.get("static_analysis") == "failed"
        and stages.get("dataflow_analysis")
        in {"failed", "skipped"}
    ):

        result.status = "failed"

    elif stages.get("issue_correlation") == "failed":

        result.status = "failed"

    elif any(
        stage.status != "completed"
        for stage in result.stages
    ):

        result.status = "partial"

    else:

        result.status = "completed"

    result.warnings.extend([
        "Static findings and data-flow traces require "
        "further validation.",

        "Repository intelligence does not establish "
        "complete vulnerability coverage.",

        "No repository code was executed by this "
        "intelligence orchestration module.",

        "A completed analysis does not imply that "
        "the repository is secure.",
    ])

    result.warnings = list(
        dict.fromkeys(result.warnings)
    )

    result.duration_seconds = _elapsed(
        started
    )


def run_repository_intelligence(
    workspace,
) -> RepositoryIntelligenceResult:
    """Execute the unified repository intelligence pipeline."""

    started = time.monotonic()

    result = RepositoryIntelligenceResult()

    logger.info(
        "Repository intelligence pipeline started."
    )

    # Stage 1: Existing static scanners.
    _run_static_analysis(
        workspace,
        result,
    )

    # Stage 2: AST repository intelligence.
    index = _run_repository_indexing(
        workspace,
        result,
    )

    # Stage 3: Cross-file relationship graph.
    graph = _run_graph_construction(
        index,
        result,
    )

    # Stage 4: Interprocedural data-flow analysis.
    _run_dataflow(
        workspace,
        index,
        graph,
        result,
    )

    # Stage 5: Unified issue correlation.
    correlation_completed = _run_correlation(
        result
    )

    # Stage 6: Evidence-driven localization.
    _run_localization(
        index,
        graph,
        result,
        correlation_completed,
    )

    # Stage 7: Execution summary.
    _finalize(
        result,
        started,
    )

    logger.info(
        "Repository intelligence completed: "
        "status=%s findings=%d issues=%d "
        "localized=%d duration=%.3fs",
        result.status,
        result.summary.total_findings,
        result.summary.total_issues,
        result.summary.localized_issues,
        result.duration_seconds,
    )

    return result
