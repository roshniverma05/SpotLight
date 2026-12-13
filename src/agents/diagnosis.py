
"""Controlled AI-powered repository issue diagnosis."""

import hashlib
import logging
import os
import time

from typing import Literal

from pydantic import BaseModel, Field

from src.agents.llm import call_model

from src.agents.request_manager import (
    CloudAuthorization,
    DiagnosisResult,
    RequestBlockedError,
    InvalidDiagnosisError,
    prepare_diagnosis_request,
    validate_diagnosis_response,
    SourceRange,
    transmitted_context,
)

from src.intelligence.context import RepositoryContext

from src.issues.correlation import CorrelatedIssue


logger = logging.getLogger(__name__)


class DiagnosisExecutionResult(BaseModel):

    issue_id: str

    status: Literal[
        "diagnosed",
        "needs_context",
        "inconclusive",
        "blocked",
        "provider_error",
        "invalid_response",
    ]

    diagnosis: DiagnosisResult | None = None

    provider: str = "groq"

    model: str = "openai/gpt-oss-120b"

    duration_seconds: float = 0

    estimated_input_tokens: int = 0

    completion_budget: int = 0

    expansion_round: int = 0

    included_files: list[str] = Field(
        default_factory=list
    )

    omitted_files: list[str] = Field(
        default_factory=list
    )

    included_ranges: list[SourceRange] = Field(default_factory=list)
    omitted_ranges: list[SourceRange] = Field(default_factory=list)

    warnings: list[str] = Field(
        default_factory=list
    )

    error_code: str | None = None

    model_called: bool = False

    patch_generation_allowed: bool = False


def _validate_provider_configuration():

    provider = os.getenv(
        "LLM_PROVIDER",
        "",
    ).strip().lower()

    model = os.getenv(
        "GROQ_MODEL",
        "",
    ).strip()

    if provider != "groq":

        raise RequestBlockedError(
            "Configured provider does not match "
            "the authorized cloud provider."
        )

    if model != "openai/gpt-oss-120b":

        raise RequestBlockedError(
            "Configured model does not match "
            "the authorized cloud model."
        )


def _classify_provider_error(
    error: Exception,
) -> str:

    # Classify errors locally without returning
    # raw provider responses or sensitive details.

    message = str(error).lower()

    if (
        "429" in message
        or "rate limit" in message
        or "rate_limit" in message
    ):

        return "rate_limit"

    if (
        "timeout" in message
        or "timed out" in message
    ):

        return "timeout"

    if (
        "401" in message
        or "403" in message
        or "unauthorized" in message
        or "authentication" in message
    ):

        return "provider_authentication"

    if (
        "truncated" in message
        or "finish_reason=length" in message
    ):

        return "completion_truncated"

    if (
        "connection" in message
        or "network" in message
    ):

        return "network_error"

    return "provider_failure"


def _finish(
    result: DiagnosisExecutionResult,
    started: float,
) -> DiagnosisExecutionResult:

    result.duration_seconds = round(
        time.monotonic() - started,
        3,
    )

    logger.info(
        "AI diagnosis completed: "
        "issue=%s status=%s duration=%.3fs "
        "model_called=%s patch_eligible=%s",
        result.issue_id,
        result.status,
        result.duration_seconds,
        result.model_called,
        result.patch_generation_allowed,
    )

    return result


from src.agents.semantic_validation import (
    evaluate_diagnosis,
)

def execute_issue_diagnosis(
    issue: CorrelatedIssue,
    context: RepositoryContext,
    authorization: CloudAuthorization,
    *,
    allowed_context_files: list[str] | None = None,
    input_budget: int = 5000,
    output_budget: int = 2048,
    expansion_round: int = 0,
) -> DiagnosisExecutionResult:
    """
    Execute one bounded diagnosis request.

    Authorization must originate from a trusted
    backend, not directly from a client request.

    No automatic retry, provider fallback, source
    retrieval or patch execution is performed here.
    """

    started = time.monotonic()

    result = DiagnosisExecutionResult(
        issue_id=issue.issue_id,
        status="blocked",
        expansion_round=expansion_round,
    )

    # Stage 1: Prepare and authorize the request.

    try:

        _validate_provider_configuration()

        prepared = prepare_diagnosis_request(
            issue,
            context,
            authorization,
            input_budget=input_budget,
            output_budget=output_budget,
            expansion_round=expansion_round,
        )

        result.estimated_input_tokens = (
            prepared.estimated_input_tokens
        )

        result.completion_budget = (
            prepared.max_completion_tokens
        )

        result.included_files = (
            prepared.included_files
        )

        result.omitted_files = (
            prepared.omitted_files
        )

        result.included_ranges = prepared.included_ranges
        result.omitted_ranges = prepared.omitted_ranges
        evidence_context = transmitted_context(context, prepared)

        # Recheck authorization and request integrity
        # immediately before provider invocation.

        if authorization.expires_at <= time.time():

            raise RequestBlockedError(
                "Cloud authorization expired."
            )

        expected_hash = hashlib.sha256(
            (
                prepared.system_prompt
                + "\n"
                + prepared.user_prompt
            ).encode("utf-8")
        ).hexdigest()

        if expected_hash != prepared.payload_sha256:

            raise RequestBlockedError(
                "Prepared request integrity mismatch."
            )

        _validate_provider_configuration()

    except RequestBlockedError as exc:

        logger.warning(
            "Diagnosis policy rejection: %s",
            str(exc),
        )

        result.error_code = "request_blocked"

        result.warnings.append(
            "Diagnosis request rejected by "
            "authorization, provider or context policy."
        )

        return _finish(result, started)

    # Stage 2: Invoke the existing Groq adapter.

    try:

        logger.info(
            "AI diagnosis request started: "
            "issue=%s expansion_round=%d",
            issue.issue_id,
            expansion_round,
        )

        result.model_called = True

        response = call_model(
            system_prompt=prepared.system_prompt,
            user_prompt=prepared.user_prompt,
            stage="repository_diagnosis",
            max_tokens=prepared.max_completion_tokens,
        )

    except Exception as error:

        result.status = "provider_error"

        result.error_code = (
            _classify_provider_error(error)
        )

        result.warnings.append(
            "The AI provider did not return "
            "a usable diagnosis response."
        )

        if result.error_code == "rate_limit":

            result.warnings.append(
                "Provider rate limit encountered. "
                "No automatic retry was performed."
            )

        return _finish(result, started)

    # Stage 3: Validate the actual model response.

    try:

        diagnosis = validate_diagnosis_response(
            response,
            prepared,
            allowed_context_files=allowed_context_files,
        )

    except InvalidDiagnosisError as exc:

        logger.warning(
            "Diagnosis validation rejected: %s",
            str(exc),
        )

        result.status = "invalid_response"

        result.error_code = "diagnosis_validation_failed"

        result.warnings.append(
            "Model output failed structured response "
            "or source evidence validation."
        )

        return _finish(result, started)

    # Stage 4: Determine downstream eligibility.

    result.diagnosis = diagnosis

    result.status = diagnosis.status

    if diagnosis.status == "diagnosed":

        semantic_result = evaluate_diagnosis(
            issue,
            evidence_context,
            diagnosis,
        )

        result.patch_generation_allowed = (
            semantic_result.patch_allowed
        )

        result.warnings.extend(
            semantic_result.warnings
        )

        logger.info(
            "Semantic diagnosis gate: "
            "status=%s patch_allowed=%s reasons=%s",
            semantic_result.status,
            semantic_result.patch_allowed,
            ",".join(semantic_result.reason_codes),
        )

        if not result.patch_generation_allowed:

            result.status = "inconclusive"

            result.error_code = (
                "semantic_verification_required"
            )

        if not result.patch_generation_allowed:

            result.warnings.append(
                "Diagnosis confidence or evidence "
                "is insufficient for automatic patch generation."
            )

    elif diagnosis.status == "needs_context":

        result.warnings.append(
            "Additional authorized source context "
            "is required before patch generation."
        )

    else:

        result.warnings.append(
            "The model could not establish "
            "a sufficiently supported diagnosis."
        )

    result.warnings.append(
        "AI diagnosis is not proof of exploitability "
        "or correctness. Independent verification "
        "is required."
    )

    return _finish(result, started)
