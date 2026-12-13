"""Two-phase autonomous repository repair using LangGraph."""

import hashlib
import logging
import threading
import time

from pathlib import Path
from typing import Any
from uuid import uuid4

from langgraph.graph import END, START, StateGraph

from src.agents.state import AgentState
from src.sandbox.runner import run_sandbox_verification

from src.agents.authorization import (
    issue_cloud_challenge,
    consume_cloud_challenge,
    CloudAuthorizationError,
)

from src.agents.request_manager import (
    context_fingerprint,
    CloudAuthorization,
    RequestBlockedError,
    prepare_diagnosis_request,
    source_range,
    transmitted_context,
)

from src.agents.diagnosis import execute_issue_diagnosis

from src.agents.patch_generator import execute_patch_generation

from src.agents.patching import (
    create_candidate_and_apply_patch,
    persist_run_manifest,
)

from src.intelligence.pipeline import run_repository_intelligence

from src.intelligence.context import (
    build_repository_context,
    _read_source,
)

from src.intelligence.context_expansion import (
    expand_repository_context,
    ContextExpansionError,
)

from src.issues.models import Issue
from src.issues.schemas import IssueInput, IssueLocalization

from src.models.repository import RepositoryWorkspace
from src.repository.paths import resolve_managed_workspace


logger = logging.getLogger(__name__)

MAX_PENDING_RUNS = 64

_pending_runs: dict[str, dict[str, Any]] = {}
_pending_lock = threading.RLock()


def _warnings(state, additions):

    return list(state.get("warnings", [])) + list(additions)


def _purge_pending_runs():

    now = time.time()

    expired = [
        key
        for key, value in _pending_runs.items()
        if value["expires_at"] <= now
    ]

    for key in expired:

        _pending_runs.pop(key, None)


def _verify_context_freshness(state):

    workspace = state["workspace"]
    context = state["repository_context"]

    root = resolve_managed_workspace(
        workspace.workspace_path
    )

    root = Path(root).resolve()

    for snippet in context.snippets:

        relative = Path(snippet.file_path)

        if relative.is_absolute() or ".." in relative.parts:

            raise ValueError(
                "Invalid context source path."
            )

        candidate = root

        for part in relative.parts:

            candidate = candidate / part

            if (
                candidate.is_symlink()
                or getattr(
                    candidate,
                    "is_junction",
                    lambda: False,
                )()
            ):

                raise ValueError(
                    "Unsafe context source path."
                )

        candidate = candidate.resolve(strict=True)

        if root not in candidate.parents:

            raise ValueError(
                "Context source escaped workspace."
            )

        if not candidate.is_file():

            raise ValueError(
                "Context source is unavailable."
            )

        if candidate.stat().st_size > 1_000_000:

            raise ValueError(
                "Context source exceeds size limit."
            )

        with candidate.open("rb") as stream:

            raw = stream.read(1_000_001)

        if len(raw) > 1_000_000:

            raise ValueError(
                "Context source exceeds size limit."
            )

        digest = hashlib.sha256(raw).hexdigest()

        if digest != snippet.source_sha256:

            raise ValueError(
                "Repository source changed after "
                "context construction."
            )

        lines = raw.decode("utf-8-sig").splitlines()

        actual = "\n".join(
            lines[
                snippet.line_start - 1:
                snippet.line_end
            ]
        )

        if actual != snippet.content:

            raise ValueError(
                "Repository context does not match source."
            )

    if context_fingerprint(context) != state["context_sha256"]:

        raise ValueError(
            "Repository context fingerprint changed."
        )


def intelligence_node(state: AgentState):

    try:

        resolve_managed_workspace(
            state["workspace"].workspace_path
        )

        result = run_repository_intelligence(
            state["workspace"]
        )

        warnings = _warnings(
            state,
            result.warnings,
        )

        if result.status == "failed":

            return {
                "intelligence_result": result,
                "status": "failed",
                "warnings": warnings,
                "error": "Repository intelligence failed.",
            }

        if not result.issues:

            return {
                "intelligence_result": result,
                "status": "no_issues",
                "warnings": warnings + [
                    "No issues were detected within the "
                    "available analyzer coverage."
                ],
            }

        return {
            "intelligence_result": result,
            "status": "analyzed",
            "warnings": warnings,
        }

    except Exception as exc:

        logger.exception(
            "Repository intelligence failed"
        )

        return {
            "status": "failed",
            "error": (
                f"Repository intelligence failed "
                f"({type(exc).__name__})."
            ),
        }


def select_issue_node(state: AgentState):

    result = state["intelligence_result"]

    localization_map = {
        item.issue_id: item
        for item in result.localizations
    }

    ordered = sorted(
        result.issues,
        key=lambda issue: (
            -issue.priority_score,
            issue.issue_id,
        ),
    )

    for issue in ordered:

        localization = localization_map.get(
            issue.issue_id
        )

        if localization is None:

            continue

        if not issue.file_path:

            continue

        try:

            context = build_repository_context(
                state["workspace"],
                issue,
                localization,
            )

        except Exception:

            logger.warning(
                "Context construction failed for an issue."
            )

            continue

        if not context.primary_context_available:

            continue

        compatible_issue = Issue(
            issue_id=issue.issue_id,
            source="repository_intelligence",
            category=issue.category,
            severity=issue.severity,
            title=issue.title,
            description=issue.correlation_reason,
            file_path=issue.file_path,
            line_start=issue.line_start,
            line_end=issue.line_end,
        )

        compatible_localization = IssueLocalization(
            issue=IssueInput(
                title=issue.title,
                description=issue.correlation_reason,
                source="repository_intelligence",
            ),
            relevant_files=localization.relevant_files,
            relevant_symbols=localization.relevant_symbols,
        )

        return {
            "correlated_issue": issue,
            "graph_localization": localization,
            "selected_issue": compatible_issue,
            "localization": compatible_localization,
            "repository_context": context,
            "context_sha256": context_fingerprint(context),
            "status": "context_ready",
            "warnings": _warnings(
                state,
                context.warnings,
            ),
        }

    return {
        "status": "blocked",
        "error": (
            "No localized issue has sufficient "
            "eligible source context."
        ),
    }


def diagnose_node(state: AgentState):

    try:

        _verify_context_freshness(state)

        result = execute_issue_diagnosis(
            issue=state["correlated_issue"],
            context=state["repository_context"],
            authorization=state["cloud_authorization"],
            input_budget=5000,
            output_budget=2048,
            expansion_round=state.get(
                "expansion_round",
                0,
            ),
        )

        updates = {
            "diagnosis_result": result,
            "diagnosis": None,
            "error": None,
            "warnings": _warnings(
                state,
                result.warnings,
            ),
        }

        if result.diagnosis is not None:

            updates["diagnosis"] = (
                result.diagnosis.model_dump_json(
                    indent=2
                )
            )

        if (
            result.status == "diagnosed"
            and result.patch_generation_allowed
        ):

            updates["status"] = "diagnosed"

        elif (
            result.status == "needs_context"
            and result.diagnosis is not None
        ):

            updates["status"] = "needs_context"

        elif result.status == "inconclusive":

            updates["status"] = "diagnosis_inconclusive"

        else:

            updates["status"] = "blocked"

            updates["error"] = (
                result.error_code
                or f"Diagnosis stopped: {result.status}"
            )

        return updates

    except Exception as exc:

        logger.error(
            "Diagnosis node failed: %s",
            type(exc).__name__,
        )

        return {
            "status": "blocked",
            "error": (
                f"Diagnosis failed "
                f"({type(exc).__name__})."
            ),
        }


def _preflight_context(
    issue,
    context,
    expansion_round,
    required_files=None,
):

    now = time.time()

    local_preflight = CloudAuthorization(
        issue_id=issue.issue_id,
        context_sha256=context_fingerprint(context),
        authorized=True,
        issued_at=now,
        expires_at=now + 60,
    )

    prepared = prepare_diagnosis_request(
        issue=issue,
        context=context,
        authorization=local_preflight,
        input_budget=5000,
        output_budget=2048,
        expansion_round=expansion_round,
    )

    transmitted_context(
        context,
        prepared,
    )

    required_ranges = {
        source_range(snippet)
        for snippet in context.snippets
        if snippet.relationship in {
            "primary",
            "expanded_context",
        }
    }

    if not required_ranges.issubset(
        set(prepared.included_ranges)
    ):

        raise RequestBlockedError(
            "Required source range exceeds token budget."
        )

    required = set(required_files or [])

    if not required.issubset(
        set(prepared.included_files)
    ):

        raise RequestBlockedError(
            "Expanded source exceeds diagnosis token budget."
        )

    return prepared.estimated_input_tokens


def expand_context_node(state: AgentState):
    """
    Expand repository context using validated
    diagnostic requests.

    Diagnostic reasons are forwarded to the context
    selection engine as relevance hints.

    Existing graph localization, source integrity,
    token budgets and authorization policies remain
    authoritative.
    """

    try:

        _verify_context_freshness(state)

        diagnosis_result = state["diagnosis_result"]

        if (
            diagnosis_result.status != "needs_context"
            or diagnosis_result.diagnosis is None
        ):

            raise ContextExpansionError(
                "No valid context request is available."
            )

        context_requests = (
            diagnosis_result.diagnosis.requested_context
        )

        if not context_requests:

            raise ContextExpansionError(
                "Diagnosis did not request additional context."
            )

        requested_files = list(
            dict.fromkeys(
                item.file_path
                for item in context_requests
            )
        )

        # Preserve validated diagnostic reasons instead
        # of discarding them during context expansion.

        requested_reasons = {}

        for item in context_requests:

            reasons = requested_reasons.setdefault(
                item.file_path,
                [],
            )

            if item.reason not in reasons:

                reasons.append(item.reason)

        requested_reasons = {
            file_path: "\n".join(reasons)
            for file_path, reasons
            in requested_reasons.items()
        }

        result = expand_repository_context(
            workspace=state["workspace"],
            context=state["repository_context"],
            localization=state["graph_localization"],
            requested_files=requested_files,
            requested_reasons=requested_reasons,
            expansion_round=state.get(
                "expansion_round",
                0,
            ),
        )

        updates = {
            "warnings": _warnings(
                state,
                result.warnings,
            ),
            "rejected_context_files": list(
                dict.fromkeys(
                    state.get(
                        "rejected_context_files",
                        [],
                    )
                    + result.rejected_files
                )
            ),
        }

        if result.status != "expanded":

            updates.update({
                "status": "diagnosis_inconclusive",
                "error": (
                    "No safe additional repository "
                    "context is available."
                ),
            })

            return updates

        # Expanded context must never inherit an
        # existing cloud authorization.

        if (
            not result.requires_authorization
            or result.context.cloud_transfer_authorized
        ):

            raise ContextExpansionError(
                "Expanded context requires fresh authorization."
            )

        # Ensure all mandatory source ranges are
        # eligible for inclusion before presenting
        # another authorization challenge.

        _preflight_context(
            state["correlated_issue"],
            result.context,
            result.expansion_round,
            required_files=result.added_files,
        )

        updates.update({
            "repository_context": result.context,
            "context_sha256": context_fingerprint(
                result.context
            ),
            "expansion_round": result.expansion_round,
            "expanded_files": list(
                dict.fromkeys(
                    state.get(
                        "expanded_files",
                        [],
                    )
                    + result.added_files
                )
            ),
            "status": "expanded_context_ready",
            "error": None,
        })

        return updates

    except (
        ContextExpansionError,
        RequestBlockedError,
        ValueError,
        OSError,
    ):

        return {
            "status": "diagnosis_inconclusive",
            "error": (
                "Additional context failed security, "
                "integrity or token-budget checks."
            ),
        }

    except Exception as exc:

        logger.error(
            "Context expansion failed: %s",
            type(exc).__name__,
        )

        return {
            "status": "blocked",
            "error": "Context expansion failed.",
        }


def generate_patch_node(state: AgentState):

    try:

        _verify_context_freshness(state)

        result = execute_patch_generation(
            workspace=state["workspace"],
            issue=state["correlated_issue"],
            context=state["repository_context"],
            diagnosis_result=state["diagnosis_result"],
            authorization=state["cloud_authorization"],
            input_budget=6000,
            output_budget=3072,
        )

        updates = {
            "patch_generation_result": result,
            "warnings": _warnings(
                state,
                result.warnings,
            ),
        }

        if result.status == "patch_ready" and result.patch:

            updates.update({
                "status": "patch_ready",
                "patch": result.patch,
                "source_hashes": result.source_hashes,
                "changed_files": result.changed_files,
            })

        elif result.status == "no_safe_patch":

            updates["status"] = "no_safe_patch"

        else:

            updates["status"] = "blocked"

            updates["error"] = (
                result.error_code
                or f"Patch generation stopped: {result.status}"
            )

        return updates

    except Exception as exc:

        logger.exception(
            "Patch generation failed"
        )

        return {
            "status": "blocked",
            "error": (
                f"Patch generation failed "
                f"({type(exc).__name__})."
            ),
        }


def apply_patch_node(state: AgentState):

    try:

        _verify_context_freshness(state)

        candidate = create_candidate_and_apply_patch(
            workspace=state["workspace"],
            run_id=state["run_id"],
            attempt=1,
            patch=state["patch"],
        )

        return {
            "candidate_path": str(candidate),
            "status": "patch_applied",
            "warnings": _warnings(
                state,
                [
                    "Patch applied to an isolated candidate. "
                    "Behavioral and security verification "
                    "remain pending."
                ],
            ),
        }

    except Exception as exc:

        logger.exception(
            "Candidate application failed"
        )

        return {
            "status": "failed",
            "error": (
                f"Candidate application failed "
                f"({type(exc).__name__})."
            ),
        }


def verify_patch_node(state: AgentState):
    """Verify an isolated repair candidate."""

    try:
        candidate_path = state.get("candidate_path")

        if not candidate_path:
            raise ValueError("Candidate path is missing.")

        verification = run_sandbox_verification(
            candidate_path
        )

        if not isinstance(verification, dict):
            raise ValueError("Invalid verification result.")

        if (
            verification.get("status") == "passed"
            and verification.get("exit_code") == 0
        ):
            return {
                "status": "verified",
                "verification": verification,
                "error": None,
            }

        return {
            "status": "verification_not_passed",
            "verification": verification,
            "warnings": _warnings(
                state,
                ["Candidate verification did not pass."],
            ),
        }

    except Exception as exc:
        logger.warning(
            "Sandbox verification unavailable: %s",
            type(exc).__name__,
        )

        return {
            "status": "verification_not_passed",
            "verification": {
                "status": "unavailable",
                "exit_code": None,
                "summary": "Sandbox verification could not be completed.",
                "logs": "",
            },
            "warnings": _warnings(
                state,
                ["Candidate remains unverified."],
            ),
        }


def finalize_node(state: AgentState):

    try:

        persist_run_manifest(
            dict(state)
        )

        return {
            "status": state.get(
                "status",
                "failed",
            ),
        }

    except Exception:

        logger.exception(
            "Manifest persistence failed"
        )

        return {
            "status": "failed",
            "error": "Run metadata could not be persisted.",
        }


def build_analysis_graph():

    graph = StateGraph(AgentState)

    graph.add_node(
        "intelligence",
        intelligence_node,
    )

    graph.add_node(
        "select_issue",
        select_issue_node,
    )

    graph.add_edge(
        START,
        "intelligence",
    )

    graph.add_conditional_edges(
        "intelligence",
        lambda state: (
            "select_issue"
            if state.get("status") == "analyzed"
            else END
        ),
        {
            "select_issue": "select_issue",
            END: END,
        },
    )

    graph.add_edge(
        "select_issue",
        END,
    )

    return graph.compile()


def build_agent_graph():

    graph = StateGraph(AgentState)

    graph.add_node(
        "diagnose",
        diagnose_node,
    )

    graph.add_node(
        "expand_context",
        expand_context_node,
    )

    graph.add_node(
        "generate_patch",
        generate_patch_node,
    )

    graph.add_node(
        "apply_patch",
        apply_patch_node,
    )

    graph.add_node(
        "finalize",
        finalize_node,
    )

    graph.add_edge(
        START,
        "diagnose",
    )

    def route_diagnosis(state):

        status = state.get("status")

        if status == "diagnosed":

            return "generate_patch"

        if status == "needs_context":

            return "expand_context"

        return "finalize"

    graph.add_conditional_edges(
        "diagnose",
        route_diagnosis,
        {
            "generate_patch": "generate_patch",
            "expand_context": "expand_context",
            "finalize": "finalize",
        },
    )

    graph.add_conditional_edges(
        "expand_context",
        lambda state: (
            END
            if state.get("status")
            == "expanded_context_ready"
            else "finalize"
        ),
        {
            END: END,
            "finalize": "finalize",
        },
    )

    graph.add_conditional_edges(
        "generate_patch",
        lambda state: (
            "apply_patch"
            if state.get("status") == "patch_ready"
            else "finalize"
        ),
        {
            "apply_patch": "apply_patch",
            "finalize": "finalize",
        },
    )

    graph.add_node(
        "verify_patch",
        verify_patch_node,
    )

    graph.add_conditional_edges(
        "apply_patch",
        lambda state: (
            "verify_patch"
            if state.get("status") == "patch_applied"
            else "finalize"
        ),
        {
            "verify_patch": "verify_patch",
            "finalize": "finalize",
        },
    )

    graph.add_edge(
        "verify_patch",
        "finalize",
    )

    graph.add_edge(
        "finalize",
        END,
    )

    return graph.compile()


def _prepare_pending_authorization(
    result,
    workspace,
    user_id,
):

    result = dict(result)

    result.pop(
        "cloud_authorization",
        None,
    )

    result.pop(
        "authorization_preview",
        None,
    )

    _verify_context_freshness(result)

    with _pending_lock:

        _purge_pending_runs()

        if len(_pending_runs) >= MAX_PENDING_RUNS:

            raise CloudAuthorizationError(
                "Too many pending repository runs."
            )

        preview = issue_cloud_challenge(
            user_id=str(user_id),
            workspace=workspace,
            context=result["repository_context"],
        )

        # Present eligible source excerpts for
        # authenticated user review.

        preview["source_excerpts"] = [
            {
                "file_path": snippet.file_path,
                "line_start": snippet.line_start,
                "line_end": snippet.line_end,
                "content": snippet.content,
            }
            for snippet in result[
                "repository_context"
            ].snippets
        ]

        preview["issue_metadata"] = (
            result["correlated_issue"].model_dump(
                mode="json",
                exclude={"supporting_findings"},
            )
        )

        preview["expansion_round"] = result.get(
            "expansion_round",
            0,
        )

        preview["expanded_files"] = result.get(
            "expanded_files",
            [],
        )

        result["status"] = (
            "awaiting_cloud_authorization"
        )

        _pending_runs[preview["challenge_id"]] = {
            "state": result,
            "expires_at": preview["expires_at"],
        }

    return {
        **result,
        "authorization_preview": preview,
    }


def run_agent_workflow(
    workspace: RepositoryWorkspace,
    *,
    user_id: str,
    supplied_issue: IssueInput | None = None,
    max_retries: int = 0,
) -> dict[str, Any]:
    """
    Run local repository analysis and prepare an
    authenticated cloud authorization challenge.
    """

    if not 0 <= max_retries <= 2:

        raise ValueError(
            "Invalid retry limit."
        )

    if supplied_issue is not None:

        raise ValueError(
            "User-reported issue investigation is not "
            "enabled in the advanced workflow yet."
        )

    initial: AgentState = {
        "run_id": str(uuid4()),
        "user_id": str(user_id),
        "workspace": workspace,
        "retry_count": 0,
        "max_retries": 0,
        "warnings": [],
        "status": "started",
    }

    result = build_analysis_graph().invoke(
        initial,
        config={
            "recursion_limit": 15,
        },
    )

    if result.get("status") != "context_ready":

        result.update(
            finalize_node(result)
        )

        return result

    result["expansion_round"] = 0
    result["expanded_files"] = []
    result["rejected_context_files"] = []

    try:

        _preflight_context(
            result["correlated_issue"],
            result["repository_context"],
            0,
        )

    except RequestBlockedError:

        result["status"] = "blocked"

        result["error"] = (
            "Initial diagnosis request failed "
            "local security or token-budget checks."
        )

        result.update(
            finalize_node(result)
        )

        return result

    return _prepare_pending_authorization(
        result,
        workspace,
        user_id,
    )


def resume_agent_workflow(
    workspace: RepositoryWorkspace,
    *,
    user_id: str,
    challenge_id: str,
    approved: bool,
) -> dict[str, Any]:
    """
    Consume authenticated approval and execute
    the authorized diagnosis and repair workflow.

    Expanded source context always requires a
    new authorization challenge.
    """

    with _pending_lock:

        _purge_pending_runs()

        pending = _pending_runs.get(
            challenge_id
        )

        if pending is None:

            raise CloudAuthorizationError(
                "Authorization is invalid or expired."
            )

        state = pending["state"]

        if state["user_id"] != str(user_id):

            raise CloudAuthorizationError(
                "Authorization is invalid."
            )

        original_workspace = state["workspace"]

        if (
            original_workspace.workspace_id
            != workspace.workspace_id
            or original_workspace.commit_sha
            != workspace.commit_sha
            or original_workspace.repository
            != workspace.repository
            or Path(
                original_workspace.workspace_path
            ).resolve()
            != Path(
                workspace.workspace_path
            ).resolve()
        ):

            raise CloudAuthorizationError(
                "Repository workspace has changed."
            )

        _verify_context_freshness(state)

        authorization = consume_cloud_challenge(
            challenge_id=challenge_id,
            user_id=str(user_id),
            workspace=workspace,
            context=state["repository_context"],
            approved=approved,
        )

        _pending_runs.pop(
            challenge_id
        )

        state = dict(state)

        state["cloud_authorization"] = authorization

    result = build_agent_graph().invoke(
        state,
        config={
            "recursion_limit": 15,
        },
    )

    # Never reuse the previous approval for
    # expanded repository context.

    result.pop(
        "cloud_authorization",
        None,
    )

    if result.get("status") == "expanded_context_ready":

        try:

            return _prepare_pending_authorization(
                result,
                workspace,
                user_id,
            )

        except CloudAuthorizationError:

            result["status"] = "blocked"

            result["error"] = (
                "Unable to prepare fresh "
                "context authorization."
            )

            result.update(
                finalize_node(result)
            )

    return result