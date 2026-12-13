
"""Structured models for repository analysis findings."""

from typing import Literal

from pydantic import BaseModel, Field


class SourceLocation(BaseModel):
    """A source-code location associated with a finding."""

    file_path: str

    line_start: int | None = Field(
        default=None,
        ge=1,
    )

    line_end: int | None = Field(
        default=None,
        ge=1,
    )

    symbol: str | None = None

    relationship: str | None = None


class DependencyDetails(BaseModel):
    """Structured dependency vulnerability information."""

    ecosystem: str

    package_name: str

    installed_version: str | None = None

    declared_version: str | None = None

    advisory_ids: list[str] = Field(
        default_factory=list
    )

    fix_versions: list[str] = Field(
        default_factory=list
    )

    direct_dependency: bool | None = None


class Finding(BaseModel):
    """A single finding discovered during repository analysis."""

    # Existing fields: backward compatibility

    category: str
    severity: str
    title: str
    description: str
    file_path: str

    line_start: int | None = None
    line_end: int | None = None

    rule_id: str | None = None

    analyzer: str

    evidence: str | None = None

    # Structured security metadata

    confidence: Literal[
        "high",
        "medium",
        "low",
        "unknown",
    ] = "unknown"

    cwe_ids: list[str] = Field(
        default_factory=list
    )

    cve_ids: list[str] = Field(
        default_factory=list
    )

    owasp_categories: list[str] = Field(
        default_factory=list
    )

    vulnerability_classes: list[str] = Field(
        default_factory=list
    )

    references: list[str] = Field(
        default_factory=list
    )

    cvss_score: float | None = Field(
        default=None,
        ge=0,
        le=10,
    )

    impact: str | None = None

    likelihood: str | None = None

    # Source-code intelligence

    language: str | None = None

    affected_symbol: str | None = None

    related_locations: list[SourceLocation] = Field(
        default_factory=list
    )

    # Dependency intelligence

    dependency: DependencyDetails | None = None

    # Code-quality metrics

    metrics: dict[str, int | float] = Field(
        default_factory=dict
    )

    # Diagnostic information

    root_cause_candidate: str | None = None

    remediation_hint: str | None = None

    expected_behavior: str | None = None

    verification_status: Literal[
        "unverified",
        "confirmed",
        "false_positive",
    ] = "unverified"


class AnalysisResult(BaseModel):
    """Repository findings and analysis coverage warnings."""

    findings: list[Finding] = Field(
        default_factory=list
    )

    warnings: list[str] = Field(
        default_factory=list
    )
