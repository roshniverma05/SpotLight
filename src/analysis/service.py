
"""Central repository analysis orchestration."""

import logging

from src.analysis.models import AnalysisResult, Finding
from src.analysis.semgrep import run_semgrep
from src.analysis.dependency import run_dependency_analysis
from src.analysis.quality import run_code_quality_analysis
from src.analysis.enrichment import enrich_finding
from src.models.repository import RepositoryWorkspace


logger = logging.getLogger(__name__)


SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "error": 1,
    "medium": 2,
    "warning": 2,
    "unknown": 3,
    "low": 4,
    "info": 5,
    "informational": 5,
}


CONFIDENCE_ORDER = {
    "high": 0,
    "medium": 1,
    "low": 2,
    "unknown": 3,
}


def _finding_identity(finding: Finding) -> str:
    """Identify exact duplicate records.

    Distinct rules, locations and supporting metadata
    remain separate until issue correlation.
    """

    normalized = finding.model_copy(
        update={
            "file_path": finding.file_path.replace("\\", "/")
        }
    )

    return normalized.model_dump_json()


def _deduplicate_findings(
    findings: list[Finding],
) -> list[Finding]:
    """Remove identical findings without losing distinct evidence."""

    unique: list[Finding] = []
    seen: set[str] = set()

    for finding in findings:

        identity = _finding_identity(finding)

        if identity in seen:
            continue

        seen.add(identity)
        unique.append(finding)

    return unique


def _sort_findings(
    findings: list[Finding],
) -> list[Finding]:
    """Provide deterministic severity and confidence ordering."""

    return sorted(
        findings,
        key=lambda finding: (
            SEVERITY_ORDER.get(
                finding.severity.lower(),
                3,
            ),
            CONFIDENCE_ORDER.get(
                finding.confidence,
                3,
            ),
            finding.file_path.replace("\\", "/"),
            finding.line_start or 0,
            finding.rule_id or "",
        ),
    )


def analyze_repository(
    workspace: RepositoryWorkspace,
) -> AnalysisResult:
    """Run repository scanners and enrich their findings."""

    findings: list[Finding] = []
    warnings: list[str] = []

    analyzers = (
        ("Semgrep", run_semgrep),
        ("Dependency analysis", run_dependency_analysis),
        ("Code quality analysis", run_code_quality_analysis),
    )

    analyzers_returned = 0
    enriched_count = 0
    enrichment_failures = 0

    for analyzer_name, analyzer in analyzers:

        logger.info(
            "Repository analyzer started: analyzer=%s",
            analyzer_name,
        )

        try:
            result = analyzer(workspace)

            # Support both legacy and structured scanner results.
            if isinstance(result, list):
                analyzer_findings = result
                analyzer_warnings = []

            else:
                analyzer_findings = result.findings
                analyzer_warnings = result.warnings

            warnings.extend(analyzer_warnings)

            analyzers_returned += 1

            logger.info(
                "Repository analyzer returned: "
                "analyzer=%s findings=%d warnings=%d",
                analyzer_name,
                len(analyzer_findings),
                len(analyzer_warnings),
            )

        except Exception as error:

            logger.error(
                "Repository analyzer failed: "
                "analyzer=%s error_type=%s",
                analyzer_name,
                type(error).__name__,
            )

            warnings.append(
                f"{analyzer_name} failed "
                f"({type(error).__name__}). "
                "Analysis coverage is incomplete."
            )

            continue

        for finding in analyzer_findings:

            try:
                enriched = enrich_finding(finding)

                findings.append(enriched)

                enriched_count += 1

            except Exception as error:

                # Preserve original findings if enrichment fails.
                findings.append(finding)

                enrichment_failures += 1

                logger.warning(
                    "Finding enrichment failed: "
                    "analyzer=%s error_type=%s",
                    analyzer_name,
                    type(error).__name__,
                )

    raw_count = len(findings)

    findings = _deduplicate_findings(findings)
    findings = _sort_findings(findings)

    if enrichment_failures:

        warnings.append(
            f"Metadata enrichment failed for "
            f"{enrichment_failures} findings. "
            "Original scanner findings were preserved."
        )

    if analyzers_returned == 0:

        warnings.append(
            "All repository analyzers failed. "
            "Repository security and quality "
            "could not be assessed."
        )

    elif analyzers_returned < len(analyzers):

        warnings.append(
            "Only part of the analysis pipeline completed. "
            "Findings represent partial coverage."
        )

    warnings.append(
        "Static analysis findings do not establish "
        "complete repository security or correctness."
    )

    warnings.append(
        "Repository tests are not run by the "
        "static-analysis endpoint; candidate verification "
        "is handled separately by the agent workflow."
    )

    warnings = list(dict.fromkeys(warnings))

    logger.info(
        "Repository analysis finished: "
        "analyzers_returned=%d total_analyzers=%d "
        "raw_findings=%d unique_findings=%d "
        "enriched_findings=%d enrichment_failures=%d "
        "warnings=%d",
        analyzers_returned,
        len(analyzers),
        raw_count,
        len(findings),
        enriched_count,
        enrichment_failures,
        len(warnings),
    )

    return AnalysisResult(
        findings=findings,
        warnings=warnings,
    )
