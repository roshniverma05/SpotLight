
"""Conservative cross-file repository relationship analysis."""

import logging

from collections import defaultdict
from dataclasses import dataclass, field

import networkx as nx

from src.intelligence.models import (
    RepositoryIndex,
    SourceFileIndex,
    ImportReference,
    CallReference,
    Symbol,
)


logger = logging.getLogger(__name__)

MAX_IMPACT_DEPTH = 5
MAX_IMPACT_NODES = 500


@dataclass
class RepositoryGraph:

    graph: nx.MultiDiGraph = field(
        default_factory=nx.MultiDiGraph
    )

    warnings: list[str] = field(
        default_factory=list
    )

    unresolved_imports: list[ImportReference] = field(
        default_factory=list
    )

    unresolved_calls: list[CallReference] = field(
        default_factory=list
    )

    resolved_imports: int = 0
    resolved_calls: int = 0


def _file_id(file_path: str) -> str:

    return f"file:{file_path}"


def _absolute_import_module(
    file: SourceFileIndex,
    reference: ImportReference,
) -> str | None:
    """Resolve repository-relative import candidates."""

    if reference.relative_level == 0:
        return reference.imported_module

    if file.file_path.endswith("__init__.py"):

        package = (
            []
            if file.module == "__root__"
            else file.module.split(".")
        )

    else:

        package = file.module.split(".")[:-1]

    levels_up = reference.relative_level - 1

    if levels_up >= len(package):
        return None

    if levels_up:

        package = package[:-levels_up]

    if reference.imported_module:

        package.extend(
            reference.imported_module.split(".")
        )

    return ".".join(package)


class GraphBuilder:
    """Construct structural and potential call relationships."""

    def __init__(
        self,
        index: RepositoryIndex,
    ):

        self.index = index
        self.result = RepositoryGraph()

        self.modules = defaultdict(list)
        self.symbols = {}

        self.symbol_lookup = defaultdict(list)
        self.import_bindings = defaultdict(list)

    def _add_nodes(self) -> None:

        for file in self.index.files:

            self.modules[file.module].append(file)

            file_id = _file_id(file.file_path)

            self.result.graph.add_node(
                file_id,
                kind="file",
                file_path=file.file_path,
                module=file.module,
            )

            for symbol in file.symbols:

                self.symbols[symbol.symbol_id] = symbol

                self.symbol_lookup[
                    (
                        symbol.module,
                        symbol.qualified_name,
                    )
                ].append(symbol)

                self.result.graph.add_node(
                    symbol.symbol_id,
                    kind=symbol.kind,
                    name=symbol.name,
                    qualified_name=symbol.qualified_name,
                    module=symbol.module,
                    file_path=symbol.file_path,
                    line_start=symbol.line_start,
                    line_end=symbol.line_end,
                )

                parent = (
                    symbol.parent_symbol_id
                    or file_id
                )

                self.result.graph.add_edge(
                    parent,
                    symbol.symbol_id,
                    relationship="contains",
                )

    def _unique_module(
        self,
        module: str,
    ) -> SourceFileIndex | None:

        matches = self.modules.get(module, [])

        if len(matches) == 1:
            return matches[0]

        return None

    def _unique_symbol(
        self,
        module: str,
        qualified_name: str,
    ) -> Symbol | None:

        matches = self.symbol_lookup.get(
            (module, qualified_name),
            [],
        )

        if len(matches) == 1:
            return matches[0]

        return None

    def _resolve_import(
        self,
        file: SourceFileIndex,
        reference: ImportReference,
    ) -> None:

        module = _absolute_import_module(
            file,
            reference,
        )

        if not module:

            self.result.unresolved_imports.append(
                reference
            )

            return

        target_file = None
        binding = None
        binding_name = None

        if reference.import_type == "import":

            target_file = self._unique_module(
                module
            )

            if target_file:

                if reference.alias:

                    binding_name = reference.alias

                    binding = (
                        "module",
                        module,
                        "",
                    )

                else:

                    binding_name = module.split(".")[0]

                    binding = (
                        "module",
                        binding_name,
                        "",
                    )

        else:

            imported_name = reference.imported_name

            if imported_name == "*":

                self.result.unresolved_imports.append(
                    reference
                )

                return

            binding_name = (
                reference.alias
                or imported_name
            )

            child_module = (
                f"{module}.{imported_name}"
            )

            module_candidate = self._unique_module(
                child_module
            )

            symbol_candidate = self._unique_symbol(
                module,
                imported_name or "",
            )

            # Do not choose between ambiguous targets.
            if module_candidate and symbol_candidate:

                self.result.unresolved_imports.append(
                    reference
                )

                return

            if module_candidate:

                target_file = module_candidate

                binding = (
                    "module",
                    child_module,
                    "",
                )

            elif symbol_candidate:

                target_file = self._unique_module(
                    module
                )

                binding = (
                    "symbol",
                    module,
                    symbol_candidate.qualified_name,
                )

        if not target_file or not binding:

            self.result.unresolved_imports.append(
                reference
            )

            return

        self.result.graph.add_edge(
            _file_id(file.file_path),
            _file_id(target_file.file_path),
            relationship="imports",
            line_number=reference.line_number,
            confidence="syntactic",
        )

        self.import_bindings[
            (
                file.file_path,
                reference.scope_symbol_id,
                binding_name,
            )
        ].append(binding)

        self.result.resolved_imports += 1

    def _scope_chain(
        self,
        symbol_id: str | None,
    ) -> list[str | None]:

        scopes = []
        current = symbol_id

        while current:

            scopes.append(current)

            symbol = self.symbols.get(current)

            if not symbol:
                break

            current = symbol.parent_symbol_id

        scopes.append(None)

        return scopes

    def _resolve_imported_call(
        self,
        file: SourceFileIndex,
        call: CallReference,
    ) -> Symbol | None:

        parts = call.callee_expression.split(".")

        head = parts[0]
        tail = parts[1:]

        for scope in self._scope_chain(
            call.caller_symbol_id
        ):

            bindings = self.import_bindings.get(
                (
                    file.file_path,
                    scope,
                    head,
                ),
                [],
            )

            if not bindings:
                continue

            unique_bindings = list(
                dict.fromkeys(bindings)
            )

            if len(unique_bindings) != 1:
                return None

            kind, module, qualified_name = (
                unique_bindings[0]
            )

            if kind == "symbol":

                target_name = ".".join(
                    [qualified_name] + tail
                )

                return self._unique_symbol(
                    module,
                    target_name,
                )

            candidates = []

            # Resolve expressions such as:
            # package.module.function()
            for split_at in range(len(tail)):

                candidate_module = ".".join(
                    [module] + tail[:split_at]
                )

                candidate_name = ".".join(
                    tail[split_at:]
                )

                candidate = self._unique_symbol(
                    candidate_module,
                    candidate_name,
                )

                if candidate:
                    candidates.append(candidate)

            unique_candidates = {
                candidate.symbol_id: candidate
                for candidate in candidates
            }

            if len(unique_candidates) == 1:

                return next(
                    iter(unique_candidates.values())
                )

            return None

        return None

    def _resolve_local_call(
        self,
        file: SourceFileIndex,
        call: CallReference,
    ) -> Symbol | None:

        expression = call.callee_expression

        caller = self.symbols.get(
            call.caller_symbol_id
        )

        # Resolve conventional self.method()
        # and cls.method() expressions.
        if expression.startswith(("self.", "cls.")):

            if caller and caller.parent_symbol_id:

                parent = self.symbols.get(
                    caller.parent_symbol_id
                )

                if parent and parent.kind == "class":

                    method = expression.split(".", 1)[1]

                    return self._unique_symbol(
                        file.module,
                        f"{parent.qualified_name}.{method}",
                    )

            return None

        # Resolve a nested function candidate.
        if caller and "." not in expression:

            nested = self._unique_symbol(
                file.module,
                f"{caller.qualified_name}.{expression}",
            )

            if nested:
                return nested

        # Resolve same-module functions or classes.
        return self._unique_symbol(
            file.module,
            expression,
        )

    def _resolve_call(
        self,
        file: SourceFileIndex,
        call: CallReference,
    ) -> None:

        if "<" in call.callee_expression:

            self.result.unresolved_calls.append(
                call
            )

            return

        imported = self._resolve_imported_call(
            file,
            call,
        )

        local = self._resolve_local_call(
            file,
            call,
        )

        candidates = {
            candidate.symbol_id: candidate
            for candidate in (imported, local)
            if candidate is not None
        }

        if len(candidates) != 1:

            self.result.unresolved_calls.append(
                call
            )

            return

        target = next(
            iter(candidates.values())
        )

        source_id = (
            call.caller_symbol_id
            or _file_id(file.file_path)
        )

        self.result.graph.add_edge(
            source_id,
            target.symbol_id,
            relationship="calls",
            line_number=call.line_number,
            column=call.column,
            confidence="syntactic",
            expression=call.callee_expression,
        )

        self.result.resolved_calls += 1

    def build(self) -> RepositoryGraph:

        self._add_nodes()

        # Resolve imports before resolving calls.
        for file in self.index.files:

            for reference in file.imports:

                self._resolve_import(
                    file,
                    reference,
                )

        for file in self.index.files:

            for call in file.calls:

                self._resolve_call(
                    file,
                    call,
                )

        self.result.warnings.extend(
            self.index.warnings
        )

        self.result.warnings.extend([
            "Resolved call edges represent static "
            "candidates, not verified runtime calls.",

            "Variable shadowing, dynamic dispatch, "
            "re-exports and runtime import configuration "
            "are not fully modeled.",

            "Unresolved references may represent "
            "external libraries, built-ins, ambiguous "
            "targets or unsupported expressions.",
        ])

        self.result.warnings = list(
            dict.fromkeys(self.result.warnings)
        )

        return self.result


def build_repository_graph(
    index: RepositoryIndex,
) -> RepositoryGraph:

    logger.info(
        "Repository relationship graph construction started."
    )

    result = GraphBuilder(index).build()

    logger.info(
        "Repository graph completed: "
        "nodes=%d edges=%d "
        "resolved_imports=%d unresolved_imports=%d "
        "resolved_calls=%d unresolved_calls=%d",
        result.graph.number_of_nodes(),
        result.graph.number_of_edges(),
        result.resolved_imports,
        len(result.unresolved_imports),
        result.resolved_calls,
        len(result.unresolved_calls),
    )

    return result


def find_related_nodes(
    repository_graph: RepositoryGraph,
    node_id: str,
    *,
    direction: str = "reverse",
    max_depth: int = 3,
    relationships: tuple[str, ...] = (
        "calls",
        "imports",
    ),
) -> list[dict]:
    """Perform bounded dependency or impact traversal."""

    graph = repository_graph.graph

    if node_id not in graph:
        return []

    if direction not in {
        "forward",
        "reverse",
    }:

        raise ValueError(
            "Direction must be forward or reverse."
        )

    max_depth = min(
        max(max_depth, 0),
        MAX_IMPACT_DEPTH,
    )

    from collections import deque

    queue = deque([(node_id, 0)])
    visited = {node_id}

    related = []

    while queue:

        current, depth = queue.popleft()

        if depth >= max_depth:
            continue

        if direction == "reverse":

            edges = graph.in_edges(
                current,
                data=True,
            )

        else:

            edges = graph.out_edges(
                current,
                data=True,
            )

        for source, target, attributes in edges:

            relationship = attributes.get(
                "relationship"
            )

            if relationship not in relationships:
                continue

            neighbor = (
                source
                if direction == "reverse"
                else target
            )

            if neighbor in visited:
                continue

            visited.add(neighbor)

            metadata = dict(
                graph.nodes[neighbor]
            )

            related.append({
                "node_id": neighbor,
                "distance": depth + 1,
                "relationship": relationship,
                **metadata,
            })

            if len(related) >= MAX_IMPACT_NODES:
                return related

            queue.append(
                (neighbor, depth + 1)
            )

    return related
