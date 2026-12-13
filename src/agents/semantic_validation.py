from src.agents.security_corroboration import (
    corroborate_security_issue,
    CorroborationResult,
)


from typing import Literal

from pydantic import BaseModel, Field

from src.agents.evidence import (
    EvidenceVerificationError,
    verify_evidence_collection,
)

from src.agents.request_manager import DiagnosisResult

from src.intelligence.context import RepositoryContext

from src.issues.correlation import CorrelatedIssue


class SemanticValidationResult(BaseModel):

    issue_id: str

    status: Literal[
        "supported",
        "needs_context",
        "unsupported",
        "inconclusive",
    ]

    patch_allowed: bool = False

    reason_codes: list[str] = Field(
        default_factory=list
    )

    warnings: list[str] = Field(
        default_factory=list
    )

    verified_evidence_count: int = 0

    evidence_files: list[str] = Field(
        default_factory=list
    )

    corroboration: CorroborationResult | None = None

    independent_verification_required: bool = True


SECURITY_CATEGORIES = frozenset({
    "security",
    "vulnerability",
    "authentication",
    "authorization",
    "injection",
    "secrets",
    "cryptography",
    "dependency_security",
})


def evaluate_diagnosis(
    issue: CorrelatedIssue,
    context: RepositoryContext,
    diagnosis: DiagnosisResult,
) -> SemanticValidationResult:

    result = SemanticValidationResult(
        issue_id=issue.issue_id,
        status="inconclusive",
    )

    def stop(status, code, warning):

        result.status = status
        result.patch_allowed = False

        result.reason_codes.append(code)
        result.warnings.append(warning)

        return result

    # -----------------------------------------
    # 1. Identity and context integrity
    # -----------------------------------------

    if (
        issue.issue_id != context.issue_id
        or issue.issue_id != diagnosis.issue_id
    ):

        return stop(
            "unsupported",
            "issue_identity_mismatch",
            "Diagnosis and repository context "
            "do not describe the same issue.",
        )

    if not context.primary_context_available:

        return stop(
            "inconclusive",
            "primary_context_missing",
            "Primary repository context is missing.",
        )

    # -----------------------------------------
    # 2. Respect the diagnosis outcome
    # -----------------------------------------

    if diagnosis.status == "needs_context":

        if not diagnosis.requested_context:

            return stop(
                "unsupported",
                "missing_context_request",
                "Additional context was requested "
                "without specific source requirements.",
            )

        return stop(
            "needs_context",
            "additional_evidence_required",
            "Further authorized investigation is required.",
        )

    if diagnosis.status == "inconclusive":

        return stop(
            "inconclusive",
            "diagnosis_inconclusive",
            "An actionable defect was not established.",
        )

    # -----------------------------------------
    # 3. Verify exact source evidence
    # -----------------------------------------

    try:

        verified = verify_evidence_collection(
            diagnosis.evidence,
            context,
            require_primary_evidence=True,
        )

    except EvidenceVerificationError:

        return stop(
            "unsupported",
            "invalid_source_evidence",
            "Diagnosis evidence failed source validation.",
        )

    result.verified_evidence_count = len(verified)

    result.evidence_files = sorted({
        item.file_path
        for item in verified
    })

    if not verified:

        return stop(
            "unsupported",
            "missing_source_evidence",
            "No verified source evidence is available.",
        )

    # -----------------------------------------
    # 4. Check unresolved assumptions
    # -----------------------------------------

    if diagnosis.assumptions:

        return stop(
            "inconclusive",
            "unresolved_assumptions",
            "The proposed diagnosis depends on "
            "unverified assumptions. Automatic repair "
            "is not permitted.",
        )

    # -----------------------------------------
    # 5. Validate repair prerequisites
    # -----------------------------------------

    if diagnosis.confidence not in {
        "high",
        "medium",
    }:

        return stop(
            "inconclusive",
            "insufficient_confidence",
            "Diagnosis confidence is insufficient.",
        )

    if not all([
        diagnosis.root_cause.strip(),
        diagnosis.impact.strip(),
        diagnosis.recommended_fix.strip(),
    ]):

        return stop(
            "unsupported",
            "incomplete_diagnosis",
            "Root cause, impact or repair "
            "requirements are incomplete.",
        )

    if (
        not diagnosis.verification_steps
        or not all(
            step.strip()
            for step in diagnosis.verification_steps
        )
    ):

        return stop(
            "unsupported",
            "missing_verification_requirements",
            "Meaningful verification requirements "
            "must accompany the proposed repair.",
        )

    if diagnosis.requested_context:

        return stop(
            "unsupported",
            "conflicting_diagnosis_status",
            "Completed diagnosis contains unresolved "
            "context requests.",
        )

    # -----------------------------------------
    # 6. Verify affected source location
    # -----------------------------------------

    primary_evidence = [
        item
        for item in verified
        if item.file_path == issue.file_path
    ]

    if not primary_evidence:

        return stop(
            "unsupported",
            "primary_issue_evidence_missing",
            "The affected issue file was not cited.",
        )

    if issue.line_start is not None:

        start = issue.line_start
        end = issue.line_end or start

        if not any(
            start <= item.line_number <= end
            for item in primary_evidence
        ):

            return stop(
                "inconclusive",
                "affected_location_not_established",
                "Evidence does not establish the "
                "reported affected source location.",
            )

    # -----------------------------------------
    # 7. Security-specific conservative policy
    # -----------------------------------------

    category = issue.category.strip().lower()

    is_security_issue = (
        category in SECURITY_CATEGORIES
        or bool(issue.cwe_ids)
        or bool(issue.cve_ids)
    )

    if is_security_issue:

        corroboration = corroborate_security_issue(
            issue,
            context,
        )

        result.corroboration = corroboration

        result.warnings.extend(
            corroboration.warnings
        )

        if corroboration.status != "corroborated":

            return stop(
                "inconclusive",
                "security_corroboration_required",
                "Security diagnosis lacks sufficient "
                "local source-to-sink corroboration.",
            )

        return stop(
            "inconclusive",
            "security_verification_required",
            "A modeled security path is available, "
            "but independent verification of the "
            "claimed defect remains necessary.",
        )

    # -----------------------------------------
    # 8. Conditional repair eligibility
    # -----------------------------------------

    result.status = "supported"

    result.patch_allowed = True

    result.reason_codes.append(
        "minimum_repair_policy_satisfied"
    )

    result.warnings.append(
        "Diagnosis satisfies minimum repair eligibility "
        "requirements. Semantic correctness and repair "
        "behavior still require independent verification."
    )

    return result
