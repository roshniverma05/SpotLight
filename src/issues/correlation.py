
"""Conservative finding correlation and remediation prioritization."""

import hashlib
import json
import logging

from collections import defaultdict
from typing import Literal

from pydantic import BaseModel, Field

from src.analysis.models import Finding


logger = logging.getLogger(__name__)


SEVERITY_RANK = {
    "critical": 5,
    "high": 4,
    "error": 4,
    "medium": 3,
    "warning": 3,
    "unknown": 2,
    "low": 1,
    "info": 0,
    "informational": 0,
}


CONFIDENCE_RANK = {
    "high": 3,
    "medium": 2,
    "low": 1,
    "unknown": 0,
}


MAX_GROUP_SIZE = 100


class CorrelatedIssue(BaseModel):
    """Candidate issue supported by one or more findings."""

    issue_id: str

    category: str
    severity: str
    confidence: str

    title: str
    file_path: str

    line_start: int | None = None
    line_end: int | None = None

    affected_symbol: str | None = None

    cwe_ids: list[str] = Field(
        default_factory=list
    )

    cve_ids: list[str] = Field(
        default_factory=list
    )

    analyzers: list[str] = Field(
        default_factory=list
    )

    supporting_findings: list[Finding] = Field(
        default_factory=list
    )

    correlation_reason: str

    priority: Literal[
        "urgent",
        "high",
        "normal",
        "low",
        "review",
    ]

    priority_score: int

    priority_reasons: list[str] = Field(
        default_factory=list
    )

    verification_status: str = "unverified"


class CorrelationResult(BaseModel):

    issues: list[CorrelatedIssue] = Field(
        default_factory=list
    )

    warnings: list[str] = Field(
        default_factory=list
    )

    total_findings: int = 0

    @property
    def total_issues(self) -> int:

        return len(self.issues)

    @property
    def grouped_findings(self) -> int:

        return self.total_findings - len(self.issues)


def _normalize_path(path: str) -> str:

    return path.replace("\\", "/")


def _severity_rank(finding: Finding) -> int:

    return SEVERITY_RANK.get(
        finding.severity.lower(),
        2,
    )


def _confidence_rank(finding: Finding) -> int:

    return CONFIDENCE_RANK.get(
        finding.confidence,
        0,
    )


def _finding_kind(finding: Finding) -> str:

    if (
        finding.dependency is not None
        or finding.analyzer.lower() == "pip-audit"
    ):
        return "dependency"

    if (
        finding.category.lower() == "code_quality"
        or finding.analyzer.lower()
        in {"lizard", "python-ast"}
    ):
        return "quality"

    if (
        finding.cwe_ids
        or finding.analyzer.lower() == "semgrep"
    ):
        return "security"

    return "other"


def _valid_range(
    finding: Finding,
) -> tuple[int, int] | None:

    start = finding.line_start
    end = finding.line_end

    if start is None or start < 1:
        return None

    if end is None:
        end = start

    if end < start:
        return None

    return start, end


def _ranges_overlap(
    first: Finding,
    second: Finding,
) -> bool:

    first_range = _valid_range(first)
    second_range = _valid_range(second)

    if not first_range or not second_range:
        return False

    return (
        first_range[0] <= second_range[1]
        and second_range[0] <= first_range[1]
    )


def _advisory_ids(
    finding: Finding,
) -> set[str]:

    identifiers = set(finding.cve_ids)

    if finding.rule_id:
        identifiers.add(finding.rule_id)

    if finding.dependency:

        identifiers.update(
            finding.dependency.advisory_ids
        )

    return {
        identifier.strip().upper()
        for identifier in identifiers
        if identifier.strip()
    }


def _dependency_match(
    first: Finding,
    second: Finding,
) -> bool:

    a = first.dependency
    b = second.dependency

    if a is None or b is None:
        return False

    if a.ecosystem.lower() != b.ecosystem.lower():
        return False

    if a.package_name.lower() != b.package_name.lower():
        return False

    if not a.declared_version or not b.declared_version:
        return False

    if a.declared_version != b.declared_version:
        return False

    # Keep separate declarations independently actionable.
    if (
        first.line_start is None
        or first.line_start != second.line_start
    ):
        return False

    return bool(
        _advisory_ids(first)
        & _advisory_ids(second)
    )


def _quality_match(
    first: Finding,
    second: Finding,
) -> bool:

    if not first.affected_symbol:
        return False

    if first.affected_symbol != second.affected_symbol:
        return False

    # Avoid combining separate definitions that
    # happen to have identical function names.
    if (
        first.line_start is None
        or first.line_start != second.line_start
    ):
        return False

    return _ranges_overlap(
        first,
        second,
    )


def _security_match(
    first: Finding,
    second: Finding,
) -> bool:

    if not _ranges_overlap(first, second):
        return False

    if (
        first.affected_symbol
        and second.affected_symbol
        and first.affected_symbol
        != second.affected_symbol
    ):
        return False

    first_cwe = {
        value.upper()
        for value in first.cwe_ids
    }

    second_cwe = {
        value.upper()
        for value in second.cwe_ids
    }

    if first_cwe and second_cwe:

        return bool(
            first_cwe & second_cwe
        )

    # Without CWE metadata, require matching rule
    # identifiers from the same analyzer.
    return bool(
        first.rule_id
        and first.rule_id == second.rule_id
        and first.analyzer == second.analyzer
    )


def _can_correlate(
    first: Finding,
    second: Finding,
) -> bool:

    if (
        _normalize_path(first.file_path)
        != _normalize_path(second.file_path)
    ):
        return False

    kind = _finding_kind(first)

    if kind != _finding_kind(second):
        return False

    if kind == "dependency":

        return _dependency_match(
            first,
            second,
        )

    if kind == "quality":

        return _quality_match(
            first,
            second,
        )

    if kind == "security":

        return _security_match(
            first,
            second,
        )

    return False


def _stable_issue_id(
    findings: list[Finding],
) -> str:
    """Generate a deterministic snapshot-specific identifier."""

    identities = []

    for finding in findings:

        identities.append(
            json.dumps(
                {
                    "analyzer": finding.analyzer,
                    "category": finding.category,
                    "rule_id": finding.rule_id,
                    "file_path": _normalize_path(
                        finding.file_path
                    ),
                    "line_start": finding.line_start,
                    "line_end": finding.line_end,
                    "symbol": finding.affected_symbol,
                    "cwe_ids": sorted(finding.cwe_ids),
                    "cve_ids": sorted(finding.cve_ids),
                    "title": finding.title,
                },
                sort_keys=True,
            )
        )

    payload = json.dumps(
        sorted(identities),
        separators=(",", ":"),
    )

    digest = hashlib.sha256(
        payload.encode("utf-8")
    ).hexdigest()

    return f"ISS-{digest[:24]}"


def _calculate_priority(
    findings: list[Finding],
) -> tuple[str, int, list[str]]:
    """Calculate heuristic remediation priority, not CVSS."""

    primary = max(
        findings,
        key=lambda finding: (
            _severity_rank(finding),
            _confidence_rank(finding),
        ),
    )

    severity = _severity_rank(primary)
    confidence = _confidence_rank(primary)

    kind = _finding_kind(primary)

    score = severity * 15

    reasons = [
        f"Highest reported severity: {primary.severity}."
    ]

    if confidence:

        score += confidence * 5

        reasons.append(
            f"Primary finding confidence: "
            f"{primary.confidence}."
        )

    if kind == "security":

        score += 10

        reasons.append(
            "Potential security weakness."
        )

    elif kind == "dependency":

        score += 5

        reasons.append(
            "Reported dependency vulnerability."
        )

    elif kind == "quality":

        score = min(score, 55)

        reasons.append(
            "Maintainability concern; "
            "not a confirmed security defect."
        )

    score = min(score, 100)

    if primary.severity.lower() == "unknown":

        priority = "review"

        reasons.append(
            "Severity requires further assessment."
        )

    elif score >= 85:
        priority = "urgent"

    elif score >= 65:
        priority = "high"

    elif score >= 35:
        priority = "normal"

    else:
        priority = "low"

    return priority, score, reasons


def _correlation_reason(
    findings: list[Finding],
) -> str:

    if len(findings) == 1:

        return (
            "Independent finding; no sufficiently "
            "related finding identified."
        )

    kind = _finding_kind(findings[0])

    if kind == "dependency":

        return (
            "Matching package, declared version, "
            "manifest location and shared advisory identifiers."
        )

    if kind == "quality":

        return (
            "Multiple maintainability observations "
            "within the same function definition."
        )

    return (
        "Overlapping source ranges with matching "
        "weakness identifiers or scanner rule identifiers. "
        "Shared root cause requires further verification."
    )


def _build_issue(
    findings: list[Finding],
) -> CorrelatedIssue:

    ordered = sorted(
        findings,
        key=lambda finding: (
            -_severity_rank(finding),
            -_confidence_rank(finding),
            finding.line_start or 0,
            finding.analyzer,
            finding.rule_id or "",
            finding.title,
        ),
    )

    primary = ordered[0]

    ranges = [
        location
        for finding in ordered
        if (location := _valid_range(finding))
        is not None
    ]

    symbols = {
        finding.affected_symbol
        for finding in ordered
        if finding.affected_symbol
    }

    priority, score, reasons = (
        _calculate_priority(ordered)
    )

    return CorrelatedIssue(
        issue_id=_stable_issue_id(ordered),
        category=primary.category,
        severity=primary.severity,
        confidence=primary.confidence,
        title=primary.title,
        file_path=_normalize_path(
            primary.file_path
        ),
        line_start=(
            min(start for start, _ in ranges)
            if ranges else None
        ),
        line_end=(
            max(end for _, end in ranges)
            if ranges else None
        ),
        affected_symbol=(
            next(iter(symbols))
            if len(symbols) == 1
            else None
        ),
        cwe_ids=sorted({
            value
            for finding in ordered
            for value in finding.cwe_ids
        }),
        cve_ids=sorted({
            value
            for finding in ordered
            for value in finding.cve_ids
        }),
        analyzers=sorted({
            finding.analyzer
            for finding in ordered
        }),
        supporting_findings=ordered,
        correlation_reason=_correlation_reason(
            ordered
        ),
        priority=priority,
        priority_score=score,
        priority_reasons=reasons,
    )


def correlate_findings(
    findings: list[Finding],
) -> CorrelationResult:
    """Group compatible findings while preserving evidence."""

    result = CorrelationResult(
        total_findings=len(findings)
    )

    buckets = defaultdict(list)

    for finding in findings:

        key = (
            _normalize_path(finding.file_path),
            _finding_kind(finding),
        )

        buckets[key].append(finding)

    group_limit_reached = False

    for key in sorted(buckets):

        candidates = sorted(
            buckets[key],
            key=lambda finding: (
                finding.line_start or 0,
                finding.line_end or 0,
                finding.rule_id or "",
                finding.analyzer,
                finding.title,
            ),
        )

        groups: list[list[Finding]] = []

        for finding in candidates:

            compatible_groups = []

            for group in groups:

                # Require compatibility with every member.
                # This avoids transitive over-merging.
                if all(
                    _can_correlate(finding, existing)
                    for existing in group
                ):

                    if len(group) < MAX_GROUP_SIZE:

                        compatible_groups.append(group)

                    else:

                        group_limit_reached = True

            if len(compatible_groups) == 1:

                compatible_groups[0].append(
                    finding
                )

            else:

                # Ambiguous matches remain independent.
                groups.append([finding])

        for group in groups:

            result.issues.append(
                _build_issue(group)
            )

    priority_order = {
        "urgent": 0,
        "high": 1,
        "review": 2,
        "normal": 3,
        "low": 4,
    }

    result.issues.sort(
        key=lambda issue: (
            priority_order[issue.priority],
            -issue.priority_score,
            issue.file_path,
            issue.line_start or 0,
            issue.issue_id,
        )
    )

    if group_limit_reached:

        result.warnings.append(
            "Correlation group size limit reached. "
            "Additional findings were retained separately."
        )

    result.warnings.extend([
        "Correlated issues represent candidate groups, "
        "not confirmed shared root causes.",

        "Priority scores are heuristic remediation "
        "scores, not CVSS scores or exploitability ratings.",

        "Issue identifiers are deterministic for matching "
        "finding sets but may change after source edits.",

        "Cross-file vulnerability correlation requires "
        "additional repository and data-flow analysis.",
    ])

    logger.info(
        "Issue correlation completed: "
        "findings=%d issues=%d grouped_findings=%d",
        result.total_findings,
        result.total_issues,
        result.grouped_findings,
    )

    return result
