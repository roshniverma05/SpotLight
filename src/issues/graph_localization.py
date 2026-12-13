
"""Evidence-driven issue localization using repository intelligence."""

import logging

from typing import Literal

from pydantic import BaseModel, Field

from src.intelligence.models import (
    RepositoryIndex,
    Symbol,
)

from src.intelligence.graph import (
    RepositoryGraph,
    find_related_nodes,
)

from src.issues.correlation import CorrelatedIssue


logger = logging.getLogger(__name__)


MAX_RELATED_LOCATIONS = 25
MAX_RELATED_FILES = 12
MAX_CALL_DEPTH = 3
MAX_IMPORT_DEPTH = 1


RELATIONSHIP_PRIORITY = {
    "primary": 0,
    "supporting_evidence": 1,
    "caller": 2,
    "callee": 3,
    "imported_by": 4,
    "imports": 5,
}


class LocalizedLocation(BaseModel):
    """A source location relevant to an issue."""

    file_path: str

    line_start: int | None = None
    line_end: int | None = None

    symbol_id: str | None = None
    symbol_name: str | None = None

    relationship: Literal[
        "primary",
        "supporting_evidence",
        "caller",
        "callee",
        "imported_by",
        "imports",
    ]

    distance: int = 0

    reason: str

    confidence: Literal[
        "high",
        "medium",
        "low",
        "unknown",
    ] = "unknown"


class GraphLocalizationResult(BaseModel):
    """Evidence and structural context for a correlated issue."""

    issue_id: str

    primary_location: LocalizedLocation

    affected_symbol: Symbol | None = None

    related_locations: list[LocalizedLocation] = Field(
        default_factory=list
    )

    relevant_files: list[str] = Field(
        default_factory=list
    )

    relevant_symbols: list[str] = Field(
        default_factory=list
    )

    warnings: list[str] = Field(
        default_factory=list
    )

    localization_method: Literal[
        "source_and_graph",
        "source_and_symbol",
        "source_only",
    ] = "source_only"


def _normalize_path(path: str) -> str:

    return path.replace("\\", "/")


def _contains_line(
    symbol: Symbol,
    line: int,
) -> bool:

    return (
        symbol.line_start
        <= line
        <= symbol.line_end
    )


def _contains_range(
    symbol: Symbol,
    start: int,
    end: int,
) -> bool:

    return (
        symbol.line_start <= start
        and symbol.line_end >= end
    )


def _symbol_size(symbol: Symbol) -> int:

    return (
        symbol.line_end
        - symbol.line_start
        + 1
    )


def _find_primary_symbol(
    issue: CorrelatedIssue,
    symbols: list[Symbol],
) -> Symbol | None:
    """Identify the smallest enclosing source symbol."""

    if not symbols:
        return None

    start = issue.line_start
    end = issue.line_end or start

    if start is not None and end is not None:

        enclosing = [
            symbol
            for symbol in symbols
            if _contains_range(
                symbol,
                start,
                end,
            )
        ]

        if enclosing:

            # Prefer the most specific enclosing
            # function, method or class.
            return min(
                enclosing,
                key=lambda symbol: (
                    _symbol_size(symbol),
                    -symbol.line_start,
                    symbol.symbol_id,
                ),
            )

    if issue.affected_symbol:

        matching = [
            symbol
            for symbol in symbols
            if issue.affected_symbol in {
                symbol.name,
                symbol.qualified_name,
            }
        ]

        if start is not None:

            matching = [
                symbol
                for symbol in matching
                if _contains_line(
                    symbol,
                    start,
                )
            ]

        if len(matching) == 1:
            return matching[0]

    return None


def _location_identity(
    location: LocalizedLocation,
) -> tuple:

    return (
        _normalize_path(location.file_path),
        location.line_start,
        location.line_end,
        location.symbol_id,
        location.relationship,
    )


def _graph_location(
    node: dict,
    relationship: str,
    reason: str,
) -> LocalizedLocation:

    is_file = node.get("kind") == "file"

    return LocalizedLocation(
        file_path=_normalize_path(
            node["file_path"]
        ),
        line_start=node.get("line_start"),
        line_end=node.get("line_end"),
        symbol_id=(
            None
            if is_file
            else node["node_id"]
        ),
        symbol_name=node.get("qualified_name"),
        relationship=relationship,
        distance=node["distance"],
        reason=reason,
        confidence=(
            "medium"
            if node["distance"] == 1
            else "low"
        ),
    )


def _collect_supporting_locations(
    issue: CorrelatedIssue,
) -> list[LocalizedLocation]:

    locations = []

    for finding in issue.supporting_findings:

        locations.append(
            LocalizedLocation(
                file_path=_normalize_path(
                    finding.file_path
                ),
                line_start=finding.line_start,
                line_end=finding.line_end,
                symbol_name=finding.affected_symbol,
                relationship="supporting_evidence",
                reason=(
                    f"Supporting scanner finding: "
                    f"{finding.analyzer}; "
                    f"rule={finding.rule_id or 'unknown'}."
                ),
                confidence=finding.confidence,
            )
        )

        for related in finding.related_locations:

            locations.append(
                LocalizedLocation(
                    file_path=_normalize_path(
                        related.file_path
                    ),
                    line_start=related.line_start,
                    line_end=related.line_end,
                    symbol_name=related.symbol,
                    relationship="supporting_evidence",
                    reason=(
                        "Related location reported "
                        "by a supporting finding."
                    ),
                    confidence=finding.confidence,
                )
            )

    return locations


def _collect_symbol_relationships(
    repository_graph: RepositoryGraph,
    symbol: Symbol,
) -> list[LocalizedLocation]:

    locations = []

    callers = find_related_nodes(
        repository_graph,
        symbol.symbol_id,
        direction="reverse",
        max_depth=MAX_CALL_DEPTH,
        relationships=("calls",),
    )

    for node in callers:

        locations.append(
            _graph_location(
                node,
                relationship="caller",
                reason=(
                    "Potential upstream caller "
                    "of the affected symbol."
                ),
            )
        )

    callees = find_related_nodes(
        repository_graph,
        symbol.symbol_id,
        direction="forward",
        max_depth=MAX_CALL_DEPTH,
        relationships=("calls",),
    )

    for node in callees:

        locations.append(
            _graph_location(
                node,
                relationship="callee",
                reason=(
                    "Potential downstream dependency "
                    "of the affected symbol."
                ),
            )
        )

    return locations


def _collect_file_relationships(
    repository_graph: RepositoryGraph,
    file_path: str,
) -> list[LocalizedLocation]:

    locations = []

    file_id = f"file:{file_path}"

    importers = find_related_nodes(
        repository_graph,
        file_id,
        direction="reverse",
        max_depth=MAX_IMPORT_DEPTH,
        relationships=("imports",),
    )

    for node in importers:

        locations.append(
            _graph_location(
                node,
                relationship="imported_by",
                reason=(
                    "Repository file importing "
                    "the affected module."
                ),
            )
        )

    dependencies = find_related_nodes(
        repository_graph,
        file_id,
        direction="forward",
        max_depth=MAX_IMPORT_DEPTH,
        relationships=("imports",),
    )

    for node in dependencies:

        locations.append(
            _graph_location(
                node,
                relationship="imports",
                reason=(
                    "Repository module imported "
                    "by the affected file."
                ),
            )
        )

    return locations


def _rank_locations(
    locations: list[LocalizedLocation],
) -> list[LocalizedLocation]:

    confidence_order = {
        "high": 0,
        "medium": 1,
        "low": 2,
        "unknown": 3,
    }

    return sorted(
        locations,
        key=lambda location: (
            RELATIONSHIP_PRIORITY[
                location.relationship
            ],
            location.distance,
            confidence_order[
                location.confidence
            ],
            location.file_path,
            location.line_start or 0,
            location.symbol_name or "",
        ),
    )


def localize_correlated_issue(
    issue: CorrelatedIssue,
    repository_index: RepositoryIndex,
    repository_graph: RepositoryGraph,
) -> GraphLocalizationResult:
    """Localize an issue using source and graph evidence."""

    primary_path = _normalize_path(
        issue.file_path
    )

    matching_files = [
        file
        for file in repository_index.files
        if _normalize_path(file.file_path)
        == primary_path
    ]

    indexed_file = (
        matching_files[0]
        if len(matching_files) == 1
        else None
    )

    symbol = _find_primary_symbol(
        issue,
        indexed_file.symbols
        if indexed_file
        else [],
    )

    primary = LocalizedLocation(
        file_path=primary_path,
        line_start=issue.line_start,
        line_end=issue.line_end,
        symbol_id=(
            symbol.symbol_id
            if symbol else None
        ),
        symbol_name=(
            symbol.qualified_name
            if symbol
            else issue.affected_symbol
        ),
        relationship="primary",
        reason=(
            "Scanner-reported source location "
            "mapped to an enclosing symbol."
            if symbol
            else "Scanner-reported source location."
        ),
        confidence=(
            "high"
            if symbol
            and issue.line_start is not None
            and _contains_range(
                symbol,
                issue.line_start,
                issue.line_end or issue.line_start,
            )
            else "medium"
            if issue.line_start is not None
            else "unknown"
        ),
    )

    result = GraphLocalizationResult(
        issue_id=issue.issue_id,
        primary_location=primary,
        affected_symbol=symbol,
        localization_method=(
            "source_and_symbol"
            if symbol
            else "source_only"
        ),
    )

    if not indexed_file:

        result.warnings.append(
            "Primary file is not available in the "
            "Python repository index. "
            "Original scanner location was preserved."
        )

    elif symbol is None:

        result.warnings.append(
            "No unambiguous enclosing symbol "
            "could be identified."
        )

    locations = _collect_supporting_locations(
        issue
    )

    graph_locations = []

    if symbol:

        graph_locations.extend(
            _collect_symbol_relationships(
                repository_graph,
                symbol,
            )
        )

    if indexed_file:

        graph_locations.extend(
            _collect_file_relationships(
                repository_graph,
                primary_path,
            )
        )

    if graph_locations:

        result.localization_method = (
            "source_and_graph"
        )

    locations.extend(graph_locations)

    ranked = _rank_locations(locations)

    seen = set()

    relevant_files = [primary_path]

    relevant_symbols = []

    if primary.symbol_name:

        relevant_symbols.append(
            primary.symbol_name
        )

    for location in ranked:

        identity = _location_identity(
            location
        )

        if identity in seen:
            continue

        if (
            len(result.related_locations)
            >= MAX_RELATED_LOCATIONS
        ):

            result.warnings.append(
                "Related location limit reached. "
                "Additional context was omitted."
            )

            break

        if (
            location.file_path
            not in relevant_files
        ):

            if (
                len(relevant_files)
                >= MAX_RELATED_FILES
            ):

                result.warnings.append(
                    "Relevant file limit reached. "
                    "Additional files were omitted."
                )

                continue

            relevant_files.append(
                location.file_path
            )

        seen.add(identity)

        result.related_locations.append(
            location
        )

        if (
            location.symbol_name
            and location.symbol_name
            not in relevant_symbols
        ):

            relevant_symbols.append(
                location.symbol_name
            )

    result.relevant_files = relevant_files
    result.relevant_symbols = relevant_symbols

    result.warnings.extend([
        "Graph relationships are potential static "
        "relationships, not verified runtime data flow.",

        "Localization confidence describes source "
        "mapping, not vulnerability exploitability.",

        "Relevant locations are bounded candidates "
        "for further investigation and repair.",
    ])

    result.warnings = list(
        dict.fromkeys(result.warnings)
    )

    logger.info(
        "Graph localization completed: "
        "issue=%s method=%s files=%d "
        "symbols=%d locations=%d",
        result.issue_id,
        result.localization_method,
        len(result.relevant_files),
        len(result.relevant_symbols),
        len(result.related_locations),
    )

    return result
