
"""Deterministic source evidence verification."""

import hashlib

from pydantic import BaseModel, Field, ConfigDict

from src.intelligence.context import RepositoryContext


class EvidenceVerificationError(ValueError):
    """Source evidence could not be verified."""


class SourceEvidence(BaseModel):

    model_config = ConfigDict(extra="forbid")

    file_path: str = Field(
        min_length=1,
        max_length=500,
    )

    line_number: int = Field(ge=1)

    source_line: str = Field(
        min_length=1,
        max_length=4000,
    )

    explanation: str = Field(
        min_length=1,
        max_length=2000,
    )


class VerifiedEvidence(BaseModel):

    file_path: str

    line_number: int

    source_line: str

    explanation: str

    source_sha256: str

    evidence_sha256: str

    verified: bool = True


def build_numbered_source_context(
    context: RepositoryContext,
) -> list[dict]:
    """
    Represent source lines with explicit repository
    line numbers instead of relying on model counting.
    """

    records = []

    for snippet in context.snippets:

        lines = snippet.content.split("\n")

        expected_count = (
            snippet.line_end
            - snippet.line_start
            + 1
        )

        if len(lines) != expected_count:

            raise EvidenceVerificationError(
                "Source snippet line range mismatch."
            )

        records.append({
            "file_path": snippet.file_path,
            "relationship": snippet.relationship,
            "line_start": snippet.line_start,
            "line_end": snippet.line_end,
            "truncated": snippet.truncated,
            "lines": [
                {
                    "line_number": number,
                    "source_line": line,
                }
                for number, line in enumerate(
                    lines,
                    start=snippet.line_start,
                )
            ],
        })

    return records


def verify_source_evidence(
    evidence: SourceEvidence,
    context: RepositoryContext,
) -> VerifiedEvidence:
    """
    Verify that a quoted source line exactly matches
    the supplied repository context.
    """

    if not evidence.source_line.strip():

        raise EvidenceVerificationError(
            "Blank source lines cannot support evidence."
        )

    matching_snippets = [
        snippet
        for snippet in context.snippets
        if (
            snippet.file_path == evidence.file_path
            and snippet.line_start
            <= evidence.line_number
            <= snippet.line_end
        )
    ]

    if not matching_snippets:

        raise EvidenceVerificationError(
            "Evidence references unavailable source."
        )

    for snippet in matching_snippets:

        lines = snippet.content.split("\n")

        expected_count = (
            snippet.line_end
            - snippet.line_start
            + 1
        )

        if len(lines) != expected_count:

            raise EvidenceVerificationError(
                "Source snippet line range mismatch."
            )

        offset = (
            evidence.line_number
            - snippet.line_start
        )

        actual_line = lines[offset]

        if not actual_line.strip():

            continue

        # Exact matching, including indentation.
        # Do not silently correct model evidence.

        if actual_line != evidence.source_line:

            continue

        digest = hashlib.sha256(
            (
                evidence.file_path
                + "\n"
                + str(evidence.line_number)
                + "\n"
                + actual_line
                + "\n"
                + snippet.source_sha256
            ).encode("utf-8")
        ).hexdigest()

        return VerifiedEvidence(
            file_path=evidence.file_path,
            line_number=evidence.line_number,
            source_line=actual_line,
            explanation=evidence.explanation,
            source_sha256=snippet.source_sha256,
            evidence_sha256=digest,
        )

    raise EvidenceVerificationError(
        "Quoted evidence does not match source code."
    )


def verify_evidence_collection(
    evidence_items: list[SourceEvidence],
    context: RepositoryContext,
    *,
    require_primary_evidence: bool = True,
) -> list[VerifiedEvidence]:

    if not evidence_items:

        raise EvidenceVerificationError(
            "No source evidence was supplied."
        )

    if len(evidence_items) > 20:

        raise EvidenceVerificationError(
            "Evidence collection exceeds its limit."
        )

    verified = []

    seen = set()

    for item in evidence_items:

        result = verify_source_evidence(
            item,
            context,
        )

        identity = (
            result.file_path,
            result.line_number,
        )

        if identity not in seen:

            verified.append(result)

            seen.add(identity)

    if require_primary_evidence:

        primary_snippets = [
            snippet
            for snippet in context.snippets
            if snippet.relationship == "primary"
        ]

        has_primary_evidence = any(
            item.file_path == snippet.file_path
            and snippet.line_start
            <= item.line_number
            <= snippet.line_end
            for item in verified
            for snippet in primary_snippets
        )

        if not has_primary_evidence:

            raise EvidenceVerificationError(
                "Evidence does not cover primary source."
            )

    return verified
