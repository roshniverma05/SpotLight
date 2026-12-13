
"""Normalize existing scanner metadata into structured findings."""

import re

from pathlib import Path

from packaging.version import Version, InvalidVersion

from src.analysis.models import Finding, DependencyDetails


CWE_PATTERN = re.compile(
    r"\bCWE-\d+\b", re.IGNORECASE
)

CVE_PATTERN = re.compile(
    r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE
)

LANGUAGES = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".java": "java",
    ".go": "go",
    ".rs": "rust",
    ".c": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".cxx": "cpp",
    ".cs": "csharp",
    ".php": "php",
    ".rb": "ruby",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".json": "json",
    ".sql": "sql",
}


def _unique(values: list[str]) -> list[str]:
    """Remove duplicate values while preserving order."""

    return list(dict.fromkeys(
        value.strip()
        for value in values
        if value.strip()
    ))


def _extract_field(
    text: str,
    label: str,
) -> str | None:
    """Extract a labeled metadata field."""

    pattern = (
        rf"(?:^|\n|;\s*)"
        rf"{re.escape(label)}:\s*([^\n;]+)"
    )

    match = re.search(
        pattern,
        text,
        re.IGNORECASE,
    )

    return match.group(1).strip() if match else None


def _split_values(value: str | None) -> list[str]:

    if not value:
        return []

    return _unique(value.split(","))


def _enrich_semgrep(finding: Finding) -> None:
    """Extract metadata preserved by the Semgrep adapter."""

    description = finding.description
    evidence = finding.evidence or ""

    cwe = _extract_field(description, "CWE")

    if not cwe:
        cwe = _extract_field(evidence, "CWE")

    finding.cwe_ids = _unique(
        finding.cwe_ids + [
            match.upper()
            for match in CWE_PATTERN.findall(cwe or "")
        ]
    )

    confidence = (
        _extract_field(description, "Confidence")
        or _extract_field(evidence, "Rule confidence")
        or ""
    ).lower()

    if confidence in {"high", "medium", "low"}:
        finding.confidence = confidence

    finding.owasp_categories = _unique(
        finding.owasp_categories
        + _split_values(
            _extract_field(description, "OWASP")
        )
    )

    finding.vulnerability_classes = _unique(
        finding.vulnerability_classes
        + _split_values(
            _extract_field(
                description,
                "Vulnerability class",
            )
        )
    )

    finding.references = _unique(
        finding.references
        + _split_values(
            _extract_field(description, "References")
        )
    )

    finding.impact = (
        finding.impact
        or _extract_field(description, "Impact")
    )

    finding.likelihood = (
        finding.likelihood
        or _extract_field(description, "Likelihood")
    )


def _enrich_dependency(finding: Finding) -> None:
    """Extract package and vulnerability information."""

    evidence = finding.evidence or ""

    package = _extract_field(evidence, "Package")

    version = _extract_field(
        evidence,
        "Declared version",
    )

    advisory = _extract_field(
        evidence,
        "Advisory",
    )

    aliases = _split_values(
        _extract_field(evidence, "Aliases")
    )

    advisory_ids = _unique(
        [
            finding.rule_id or "",
            advisory or "",
        ] + aliases
    )

    finding.cve_ids = _unique(
        finding.cve_ids + [
            match.upper()
            for advisory_id in advisory_ids
            for match in CVE_PATTERN.findall(advisory_id)
        ]
    )

    raw_fix_versions = _split_values(
        _extract_field(
            evidence,
            "Reported fix versions",
        )
    )

    fix_versions = []

    for value in raw_fix_versions:

        try:
            fix_versions.append(str(Version(value)))

        except InvalidVersion:
            continue

    if package and finding.dependency is None:

        finding.dependency = DependencyDetails(
            ecosystem="PyPI",
            package_name=package,
            declared_version=version,
            advisory_ids=advisory_ids,
            fix_versions=_unique(fix_versions),
        )


def _enrich_quality(finding: Finding) -> None:
    """Extract function names and numerical metrics."""

    evidence = finding.evidence or ""

    finding.affected_symbol = (
        finding.affected_symbol
        or _extract_field(evidence, "Function")
    )

    metric_mapping = {
        "Cyclomatic complexity": "cyclomatic_complexity",
        "Non-comment lines": "non_comment_lines",
        "Parameter count": "parameter_count",
        "Maximum nesting depth": "nesting_depth",
        "Deepest control-flow line": "deepest_control_flow_line",
        "Threshold": "threshold",
    }

    for label, metric_name in metric_mapping.items():

        value = _extract_field(evidence, label)

        if value is None:
            continue

        try:
            number = int(value)

        except ValueError:
            continue

        if number >= 0:
            finding.metrics.setdefault(
                metric_name,
                number,
            )


def enrich_finding(finding: Finding) -> Finding:
    """Return a structured copy without mutating the input."""

    enriched = finding.model_copy(deep=True)

    if enriched.language is None:

        extension = Path(
            enriched.file_path
        ).suffix.lower()

        enriched.language = LANGUAGES.get(extension)

    analyzer = enriched.analyzer.lower()

    if analyzer == "semgrep":
        _enrich_semgrep(enriched)

    elif analyzer == "pip-audit":
        _enrich_dependency(enriched)

    elif analyzer in {"lizard", "python-ast"}:
        _enrich_quality(enriched)

    return enriched


def enrich_findings(
    findings: list[Finding],
) -> list[Finding]:
    """Enrich a collection of normalized scanner findings."""

    return [
        enrich_finding(finding)
        for finding in findings
    ]
