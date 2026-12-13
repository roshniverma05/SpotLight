
from typing import Literal

from pydantic import BaseModel, Field

from src.issues.correlation import CorrelatedIssue

from src.intelligence.context import RepositoryContext


class CorroborationResult(BaseModel):

    issue_id: str

    status: Literal[
        "corroborated",
        "needs_context",
        "not_corroborated",
        "unsupported_category",
    ]

    vulnerability_type: str | None = None

    analyzer: str | None = None

    source_locations: list[dict] = Field(
        default_factory=list
    )

    sink_locations: list[dict] = Field(
        default_factory=list
    )

    missing_context_files: list[str] = Field(
        default_factory=list
    )

    reason_codes: list[str] = Field(
        default_factory=list
    )

    warnings: list[str] = Field(
        default_factory=list
    )

    exploitability_confirmed: bool = False

    independent_verification_required: bool = True


def _location_available(
    context: RepositoryContext,
    file_path: str,
    line: int,
) -> bool:

    return any(
        snippet.file_path == file_path
        and snippet.line_start <= line <= snippet.line_end
        for snippet in context.snippets
    )


def _location_record(location) -> dict:

    return {
        "file_path": location.file_path,
        "line_start": location.line_start,
        "line_end": location.line_end,
        "symbol": location.symbol,
        "relationship": location.relationship,
    }


def corroborate_security_issue(
    issue: CorrelatedIssue,
    context: RepositoryContext,
) -> CorroborationResult:

    result = CorroborationResult(
        issue_id=issue.issue_id,
        status="not_corroborated",
    )

    if issue.issue_id != context.issue_id:

        result.reason_codes.append(
            "issue_identity_mismatch"
        )

        return result

    # Use only locally generated supporting findings.
    # AI claims are not independent corroboration.

    candidates = [
        finding
        for finding in issue.supporting_findings
        if (
            finding.analyzer == "spotlight-dataflow"
            and finding.rule_id
            == "spotlight.python.command-taint"
            and "CWE-78" in finding.cwe_ids
            and finding.file_path == issue.file_path
        )
    ]

    if "CWE-78" not in issue.cwe_ids and not candidates:

        result.status = "unsupported_category"

        result.reason_codes.append(
            "no_supported_corroboration_strategy"
        )

        return result

    result.vulnerability_type = "command_injection"

    if not candidates:

        result.reason_codes.append(
            "no_matching_local_dataflow_finding"
        )

        result.warnings.append(
            "No matching modeled source-to-sink "
            "finding is available. This does not "
            "establish that the repository is safe."
        )

        return result

    missing_files = set()

    for finding in candidates:

        if finding.line_start is None:
            continue

        finding_start = finding.line_start
        finding_end = finding.line_end or finding_start

        # Require the same affected operation.

        if issue.line_start is not None:

            issue_start = issue.line_start
            issue_end = issue.line_end or issue_start

            if (
                finding_end < issue_start
                or finding_start > issue_end
            ):
                continue

        locations = finding.related_locations

        if not locations:
            continue

        sources = [
            location
            for location in locations
            if (
                location.relationship or ""
            ).startswith("Untrusted source: ")
        ]

        sinks = [
            location
            for location in locations
            if (
                location.relationship or ""
            ).startswith(
                "Potential command execution: "
            )
        ]

        if not sources or not sinks:
            continue

        matching_sinks = [
            location
            for location in sinks
            if (
                location.file_path == finding.file_path
                and location.line_start == finding_start
            )
        ]

        if not matching_sinks:
            continue

        # The analyzer's trace must terminate at
        # the reported command execution operation.

        last = locations[-1]

        if last not in matching_sinks:
            continue

        if not any(
            source != last
            for source in sources
        ):
            continue

        # Require all modeled trace locations to
        # be present in the supplied context.

        missing = set()

        for location in locations:

            if (
                location.line_start is None
                or not _location_available(
                    context,
                    location.file_path,
                    location.line_start,
                )
            ):

                missing.add(location.file_path)

        if missing:

            missing_files.update(missing)

            continue

        result.status = "corroborated"

        result.analyzer = finding.analyzer

        result.source_locations = [
            _location_record(location)
            for location in sources
        ]

        result.sink_locations = [
            _location_record(location)
            for location in matching_sinks
        ]

        result.reason_codes.append(
            "modeled_source_to_sink_trace_available"
        )

        result.warnings.extend([
            "Local static analysis corroborates a "
            "potential command injection path.",

            "Path feasibility and sanitizer "
            "effectiveness remain unverified.",

            "Corroboration does not confirm "
            "exploitability or authorize a repair.",
        ])

        return result

    if missing_files:

        result.status = "needs_context"

        result.missing_context_files = sorted(
            missing_files
        )

        result.reason_codes.append(
            "trace_context_incomplete"
        )

        result.warnings.append(
            "Additional authorized source ranges "
            "are required to inspect the complete trace."
        )

        return result

    result.reason_codes.append(
        "matching_source_to_sink_trace_unavailable"
    )

    return result
