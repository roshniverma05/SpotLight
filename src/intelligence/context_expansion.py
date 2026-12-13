import ast
import re
import logging

from pathlib import Path, PurePosixPath
from typing import Literal

from pydantic import BaseModel, Field

from src.intelligence.context import (
    ContextSnippet,
    RepositoryContext,
    MAX_CONTEXT_CHARS,
    MAX_CONTEXT_FILES,
    DEFAULT_LINE_RADIUS,
    _is_allowed_path,
    _contains_sensitive_content,
    _read_source,
)

from src.issues.graph_localization import (
    GraphLocalizationResult,
)

from src.repository.acquisition import (
    resolve_managed_workspace,
)


logger = logging.getLogger(__name__)


MAX_EXPANSION_ROUNDS = 2
MAX_REQUESTED_FILES = 6
MAX_EXPANSION_FILE_CHARS = 4000
MAX_CONTEXT_SNIPPETS = 12


class ContextExpansionError(ValueError):
    """Repository context expansion policy violation."""


class ContextExpansionResult(BaseModel):

    issue_id: str

    status: Literal[
        "expanded",
        "no_safe_expansion",
        "limit_reached",
    ]

    context: RepositoryContext

    expansion_round: int = 0

    added_files: list[str] = Field(
        default_factory=list
    )

    rejected_files: list[str] = Field(
        default_factory=list
    )

    warnings: list[str] = Field(
        default_factory=list
    )

    requires_authorization: bool = False


def _safe_request_path(file_path: str) -> bool:

    if not isinstance(file_path, str):
        return False

    if not file_path or len(file_path) > 500:
        return False

    if any(
        ord(char) < 32 or ord(char) == 127
        for char in file_path
    ):
        return False

    if "\\" in file_path or ":" in file_path:
        return False

    path = PurePosixPath(file_path)

    if (
        path.is_absolute()
        or not path.parts
        or ".." in path.parts
        or path.as_posix() != file_path
    ):
        return False

    reserved = {
        "CON", "PRN", "AUX", "NUL",
        *{f"COM{i}" for i in range(1, 10)},
        *{f"LPT{i}" for i in range(1, 10)},
    }

    for part in path.parts:

        if part.endswith((".", " ")):
            return False

        if part.split(".")[0].upper() in reserved:
            return False

        if any(char in part for char in '<>"|?*'):
            return False

    if _contains_sensitive_content(file_path):
        return False

    return _is_allowed_path(file_path)


def get_expansion_candidates(
    localization: GraphLocalizationResult,
) -> list[str]:

    candidates = [
        localization.primary_location.file_path,
        *[
            location.file_path
            for location in localization.related_locations
        ],
        *localization.relevant_files,
    ]

    return list(dict.fromkeys(
        file_path
        for file_path in candidates
        if _safe_request_path(file_path)
    ))


def _verify_existing_context(
    root: Path,
    context: RepositoryContext,
) -> None:

    if not context.primary_context_available:

        raise ContextExpansionError(
            "Primary source context unavailable."
        )

    if not context.snippets:

        raise ContextExpansionError(
            "Existing source context is empty."
        )

    if not any(
        snippet.relationship == "primary"
        for snippet in context.snippets
    ):

        raise ContextExpansionError(
            "Primary source snippet is missing."
        )

    for snippet in context.snippets:

        if not _safe_request_path(snippet.file_path):

            raise ContextExpansionError(
                "Existing context contains an unsafe path."
            )

        try:

            source, digest = _read_source(
                root,
                snippet.file_path,
            )

        except (
            OSError,
            ValueError,
            UnicodeError,
            RuntimeError,
        ):

            raise ContextExpansionError(
                "Existing source could not be verified."
            ) from None

        if digest != snippet.source_sha256:

            raise ContextExpansionError(
                "Repository source changed before expansion."
            )

        lines = source.splitlines()

        if not (
            1 <= snippet.line_start
            <= snippet.line_end
            <= len(lines)
        ):

            raise ContextExpansionError(
                "Existing source range is invalid."
            )

        actual = "\n".join(
            lines[
                snippet.line_start - 1:
                snippet.line_end
            ]
        )

        if actual != snippet.content:

            raise ContextExpansionError(
                "Existing source context does not match."
            )


def _find_target_location(
    file_path: str,
    localization: GraphLocalizationResult,
) -> tuple[int | None, int | None]:

    primary = localization.primary_location

    if primary.file_path == file_path:

        return primary.line_start, primary.line_end

    for location in localization.related_locations:

        if (
            location.file_path == file_path
            and location.line_start is not None
        ):

            return (
                location.line_start,
                location.line_end,
            )

    return None, None


def _verify_non_overlapping_ranges(
    context: RepositoryContext,
) -> None:

    by_file = {}

    for snippet in context.snippets:

        if not (
            1 <= snippet.line_start <= snippet.line_end
        ):

            raise ContextExpansionError(
                "Invalid source range."
            )

        by_file.setdefault(
            snippet.file_path,
            [],
        ).append(snippet)

    for snippets in by_file.values():

        ordered = sorted(
            snippets,
            key=lambda item: item.line_start,
        )

        hashes = {
            item.source_sha256
            for item in ordered
        }

        if len(hashes) != 1:

            raise ContextExpansionError(
                "Inconsistent source fingerprints."
            )

        for previous, current in zip(
            ordered,
            ordered[1:],
        ):

            if current.line_start <= previous.line_end:

                raise ContextExpansionError(
                    "Overlapping source ranges."
                )


def _semantic_candidates(
    source: str,
    file_path: str,
    localization: GraphLocalizationResult,
    reason: str,
    covered: set[int],
) -> list[tuple[int, int]]:
    """
    Rank local Python definitions using untrusted
    diagnostic hints.

    Diagnostic reasons influence source relevance only.
    They do not authorize access to additional files.
    """

    if not file_path.endswith(".py") or not reason:
        return []

    try:

        tree = ast.parse(source)

    except (
        SyntaxError,
        ValueError,
        RecursionError,
    ):

        return []

    identifiers = set(
        re.findall(
            r"[A-Za-z_][A-Za-z0-9_]*",
            reason.lower(),
        )
    )

    locations = [
        localization.primary_location,
        *localization.related_locations,
    ]

    ranked = []

    for node in ast.walk(tree):

        if not isinstance(
            node,
            (
                ast.FunctionDef,
                ast.AsyncFunctionDef,
                ast.ClassDef,
            ),
        ):

            continue

        start = min(
            [node.lineno]
            + [
                decorator.lineno
                for decorator in node.decorator_list
            ]
        )

        end = node.end_lineno or node.lineno

        if any(
            number in covered
            for number in range(start, end + 1)
        ):

            continue

        score = 0

        # Prefer explicitly requested symbol names.

        if node.name.lower() in identifiers:

            score += 100

        # Match individual symbol-name components.

        name_parts = set(
            re.findall(
                r"[a-z0-9]+",
                node.name.lower(),
            )
        )

        score += 10 * len(
            name_parts & identifiers
        )

        # Reuse graph-localized symbol information.

        for location in locations:

            if location.file_path != file_path:

                continue

            symbol_name = location.symbol_name or ""

            if (
                symbol_name.rsplit(".", 1)[-1]
                != node.name
            ):

                continue

            if (
                location.line_start is not None
                and not (
                    start <= location.line_start <= end
                )
            ):

                continue

            score += max(
                1,
                15 - location.distance * 3,
            )

        if score > 0:

            ranked.append(
                (score, start, end)
            )

    ranked.sort(
        key=lambda item: (
            -item[0],
            item[2] - item[1],
            item[1],
        )
    )

    return [
        (start, end)
        for _, start, end in ranked
    ]


def _find_uncovered_range(
    source: str,
    file_path: str,
    localization: GraphLocalizationResult,
    snippets: list[ContextSnippet],
    character_budget: int,
    reason: str = "",
) -> tuple[int, int, str, bool]:

    lines = source.splitlines()

    if not lines or character_budget <= 0:

        raise ValueError(
            "Source or context budget unavailable."
        )

    existing = [
        snippet
        for snippet in snippets
        if snippet.file_path == file_path
    ]

    covered = set()

    for snippet in existing:

        covered.update(
            range(
                snippet.line_start,
                snippet.line_end + 1,
            )
        )

    # Prefer complete, relevant source definitions.

    semantic_ranges = _semantic_candidates(
        source=source,
        file_path=file_path,
        localization=localization,
        reason=reason,
        covered=covered,
    )

    for first, last in semantic_ranges:

        content = "\n".join(
            lines[first - 1:last]
        )

        if (
            content.strip()
            and len(content) <= character_budget
            and not _contains_sensitive_content(content)
        ):

            return (
                first,
                last,
                content,
                first > 1 or last < len(lines),
            )

    # Preserve graph-localized fallback for unsupported
    # languages and incomplete or oversized definitions.

    locations = [
        localization.primary_location,
        *localization.related_locations,
    ]

    candidates = []

    for location in locations:

        if location.file_path != file_path:
            continue

        if location.line_start is None:
            continue

        start = location.line_start
        end = location.line_end or start

        if not 1 <= start <= end <= len(lines):
            continue

        for number in range(start, end + 1):

            if (
                number not in covered
                and lines[number - 1].strip()
            ):

                candidates.append(number)

                break

    # A newly requested graph-localized file may
    # not have an exact source location.

    if not candidates and not existing:

        for number, line in enumerate(lines, start=1):

            if line.strip():

                candidates.append(number)

                break

    for target_line in dict.fromkeys(candidates):

        if target_line in covered:
            continue

        start = target_line
        end = target_line

        used = len(lines[target_line - 1])

        if used > character_budget:
            continue

        # Expand around the target without crossing
        # existing ranges or exceeding the budget.

        for _ in range(DEFAULT_LINE_RADIUS):

            changed = False

            previous = start - 1

            if (
                previous >= 1
                and previous not in covered
            ):

                cost = len(lines[previous - 1]) + 1

                if used + cost <= character_budget:

                    start = previous
                    used += cost
                    changed = True

            following = end + 1

            if (
                following <= len(lines)
                and following not in covered
            ):

                cost = len(lines[following - 1]) + 1

                if used + cost <= character_budget:

                    end = following
                    used += cost
                    changed = True

            if not changed:
                break

        content = "\n".join(
            lines[start - 1:end]
        )

        if not content.strip():
            continue

        return (
            start,
            end,
            content,
            start > 1 or end < len(lines),
        )

    raise ValueError(
        "No uncovered graph-localized source range."
    )


def expand_repository_context(
    workspace,
    context: RepositoryContext,
    localization: GraphLocalizationResult,
    requested_files: list[str],
    *,
    requested_reasons: dict[str, str] | None = None,
    expansion_round: int = 0,
    max_characters: int = MAX_CONTEXT_CHARS,
    max_files: int = MAX_CONTEXT_FILES,
) -> ContextExpansionResult:
    """
    Construct additional local repository context.

    Supports multiple non-overlapping source ranges
    within the same graph-localized repository file.

    Diagnostic reasons improve source selection but
    never extend repository access permissions.

    This function does not authorize or perform
    cloud transmission.
    """

    if context.issue_id != localization.issue_id:

        raise ContextExpansionError(
            "Context and localization identifiers differ."
        )

    if not 0 <= expansion_round <= MAX_EXPANSION_ROUNDS:

        raise ContextExpansionError(
            "Invalid context expansion round."
        )

    expanded = context.model_copy(deep=True)

    # Authorization never carries over to new context.

    expanded.cloud_transfer_authorized = False

    expanded.total_characters = sum(
        len(snippet.content)
        for snippet in expanded.snippets
    )

    result = ContextExpansionResult(
        issue_id=context.issue_id,
        status="no_safe_expansion",
        context=expanded,
        expansion_round=expansion_round,
    )

    if expansion_round >= MAX_EXPANSION_ROUNDS:

        result.status = "limit_reached"

        result.warnings.append(
            "Maximum context expansion rounds reached."
        )

        return result

    if len(requested_files) > MAX_REQUESTED_FILES:

        raise ContextExpansionError(
            "Too many requested context files."
        )

    max_characters = min(
        MAX_CONTEXT_CHARS,
        max(1, max_characters),
    )

    max_files = min(
        MAX_CONTEXT_FILES,
        max(1, max_files),
    )

    root = Path(
        resolve_managed_workspace(
            workspace.workspace_path
        )
    ).resolve(strict=True)

    _verify_existing_context(root, context)

    _verify_non_overlapping_ranges(context)

    existing_files = {
        snippet.file_path
        for snippet in expanded.snippets
    }

    if (
        expanded.total_characters > max_characters
        or len(existing_files) > max_files
        or len(expanded.snippets) > MAX_CONTEXT_SNIPPETS
    ):

        raise ContextExpansionError(
            "Existing context exceeds expansion limits."
        )

    allowed_files = set(
        get_expansion_candidates(localization)
    )

    for file_path in dict.fromkeys(requested_files):

        if not _safe_request_path(file_path):

            result.rejected_files.append(
                "[unsafe path]"
            )

            result.warnings.append(
                "A requested path violated security policy."
            )

            continue

        if file_path not in allowed_files:

            result.rejected_files.append(file_path)

            result.warnings.append(
                "A requested file was outside "
                "the graph-localized context."
            )

            continue

        remaining = (
            max_characters
            - expanded.total_characters
        )

        if (
            remaining <= 0
            or len(expanded.snippets) >= MAX_CONTEXT_SNIPPETS
            or (
                file_path not in existing_files
                and len(existing_files) >= max_files
            )
        ):

            expanded.budget_exhausted = True

            result.rejected_files.append(file_path)

            result.warnings.append(
                "Context expansion budget exhausted."
            )

            continue

        try:

            source, digest = _read_source(
                root,
                file_path,
            )

            reason = (requested_reasons or {}).get(
                file_path,
                "",
            )

            first, last, content, truncated = (
                _find_uncovered_range(
                    source=source,
                    file_path=file_path,
                    localization=localization,
                    snippets=expanded.snippets,
                    character_budget=min(
                        remaining,
                        MAX_EXPANSION_FILE_CHARS,
                    ),
                    reason=reason,
                )
            )

            if (
                not content.strip()
                or _contains_sensitive_content(content)
            ):

                raise ValueError(
                    "No meaningful safe source content."
                )

            snippet = ContextSnippet(
                file_path=file_path,
                line_start=first,
                line_end=last,
                content=content,
                source_sha256=digest,
                relationship="expanded_context",
                truncated=truncated,
            )

        except (
            OSError,
            UnicodeError,
            ValueError,
            RuntimeError,
        ):

            result.rejected_files.append(file_path)

            result.warnings.append(
                "A requested file failed source, "
                "security, range or budget validation."
            )

            continue

        expanded.snippets.append(snippet)

        expanded.total_characters += len(content)

        existing_files.add(file_path)

        result.added_files.append(file_path)

    if result.added_files:

        # Verify the entire expanded context before
        # handing it to the authorization layer.

        _verify_existing_context(
            root,
            expanded,
        )

        _verify_non_overlapping_ranges(expanded)

        result.status = "expanded"

        result.expansion_round = expansion_round + 1

        result.requires_authorization = True

        result.warnings.append(
            "Expanded source requires fresh "
            "cloud authorization."
        )

    else:

        result.warnings.append(
            "No safe additional source context "
            "could be constructed."
        )

    result.warnings = list(
        dict.fromkeys(result.warnings)
    )

    expanded.warnings = list(
        dict.fromkeys(
            expanded.warnings + result.warnings
        )
    )

    logger.info(
        "Context expansion completed: "
        "status=%s round=%d added=%d rejected=%d "
        "characters=%d",
        result.status,
        result.expansion_round,
        len(result.added_files),
        len(result.rejected_files),
        expanded.total_characters,
    )

    return result