
"""Bounded, non-executing Python repository indexing."""

import ast
import io
import logging
import os
import time
import tokenize

from pathlib import Path

from src.models.repository import RepositoryWorkspace

from src.intelligence.models import (
    Symbol,
    ImportReference,
    CallReference,
    SourceFileIndex,
    RepositoryIndex,
)


logger = logging.getLogger(__name__)


MAX_FILE_BYTES = 1_000_000
MAX_SOURCE_FILES = 5000
MAX_DIRECTORIES = 5000
MAX_INDEX_SECONDS = 120
MAX_AST_NODES = 100_000
MAX_TOTAL_RECORDS = 100_000
MAX_EXPRESSION_LENGTH = 500


IGNORED_DIRECTORIES = {
    ".git",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    "node_modules",
    ".idea",
    ".vscode",
    "dist",
    "build",
    "target",
    ".next",
    "coverage",
    "vendor",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
}


def _is_safe_path(
    path: Path,
    root: Path,
) -> bool:
    """Reject links and paths outside the repository."""

    try:
        relative = path.relative_to(root)

        current = root

        for part in relative.parts:

            current = current / part

            if current.is_symlink():
                return False

            is_junction = getattr(
                current,
                "is_junction",
                None,
            )

            if is_junction and is_junction():
                return False

        path.resolve(strict=True).relative_to(root)

        return True

    except (OSError, ValueError, RuntimeError):
        return False


def _module_name(relative_path: str) -> str:
    """Derive a repository-relative Python module name."""

    path = Path(relative_path)

    parts = list(
        path.with_suffix("").parts
    )

    if parts and parts[-1] == "__init__":
        parts.pop()

    return ".".join(parts) or "__root__"


def _expression_name(node: ast.AST) -> str:
    """Represent simple expressions without evaluating them."""

    if isinstance(node, ast.Name):
        return node.id[:MAX_EXPRESSION_LENGTH]

    if isinstance(node, ast.Attribute):

        parent = _expression_name(node.value)

        return (
            f"{parent}.{node.attr}"
        )[:MAX_EXPRESSION_LENGTH]

    if isinstance(node, ast.Call):
        return "<dynamic-call>"

    if isinstance(node, ast.Subscript):
        return "<dynamic-subscript>"

    return f"<{type(node).__name__}>"


def _parameter_names(
    arguments: ast.arguments,
) -> list[str]:
    """Extract all declared parameter names."""

    names = [
        argument.arg
        for argument in (
            arguments.posonlyargs
            + arguments.args
        )
    ]

    if arguments.vararg:
        names.append(
            "*" + arguments.vararg.arg
        )

    names.extend(
        argument.arg
        for argument in arguments.kwonlyargs
    )

    if arguments.kwarg:
        names.append(
            "**" + arguments.kwarg.arg
        )

    return names


class PythonIndexVisitor(ast.NodeVisitor):
    """Collect symbols, imports and calls from Python AST."""

    def __init__(
        self,
        file_index: SourceFileIndex,
    ):
        self.file_index = file_index
        self.scope: list[Symbol] = []

    def _current_symbol_id(self) -> str | None:

        if not self.scope:
            return None

        return self.scope[-1].symbol_id

    def _qualified_name(
        self,
        name: str,
    ) -> str:

        names = [
            symbol.name
            for symbol in self.scope
        ]

        names.append(name)

        return ".".join(names)

    def _create_symbol(
        self,
        node,
        kind: str,
        parameters: list[str] | None = None,
    ) -> Symbol:

        qualified_name = self._qualified_name(
            node.name
        )

        decorators = []

        for decorator in node.decorator_list:

            expression = (
                decorator.func
                if isinstance(decorator, ast.Call)
                else decorator
            )

            decorators.append(
                _expression_name(expression)
            )

        symbol = Symbol(
            symbol_id=(
                f"{self.file_index.file_path}:"
                f"{qualified_name}:"
                f"{node.lineno}"
            ),
            name=node.name,
            qualified_name=qualified_name,
            module=self.file_index.module,
            file_path=self.file_index.file_path,
            kind=kind,
            line_start=node.lineno,
            line_end=(
                node.end_lineno
                or node.lineno
            ),
            parent_symbol_id=(
                self._current_symbol_id()
            ),
            parameters=parameters or [],
            decorators=decorators,
        )

        self.file_index.symbols.append(symbol)

        return symbol

    def _visit_function(
        self,
        node,
        is_async: bool,
    ) -> None:

        is_method = (
            bool(self.scope)
            and self.scope[-1].kind == "class"
        )

        if is_method:
            kind = (
                "async_method"
                if is_async
                else "method"
            )

        else:
            kind = (
                "async_function"
                if is_async
                else "function"
            )

        symbol = self._create_symbol(
            node,
            kind,
            _parameter_names(node.args),
        )

        # Defaults and decorators are evaluated in
        # the enclosing scope, not the function body.

        for decorator in node.decorator_list:
            self.visit(decorator)

        self.visit(node.args)

        if node.returns is not None:
            self.visit(node.returns)

        self.scope.append(symbol)

        try:

            for statement in node.body:
                self.visit(statement)

        finally:
            self.scope.pop()

    def visit_FunctionDef(
        self,
        node: ast.FunctionDef,
    ) -> None:

        self._visit_function(
            node,
            is_async=False,
        )

    def visit_AsyncFunctionDef(
        self,
        node: ast.AsyncFunctionDef,
    ) -> None:

        self._visit_function(
            node,
            is_async=True,
        )

    def visit_ClassDef(
        self,
        node: ast.ClassDef,
    ) -> None:

        symbol = self._create_symbol(
            node,
            "class",
        )

        for decorator in node.decorator_list:
            self.visit(decorator)

        for base in node.bases:
            self.visit(base)

        for keyword in node.keywords:
            self.visit(keyword)

        self.scope.append(symbol)

        try:

            for statement in node.body:
                self.visit(statement)

        finally:
            self.scope.pop()

    def visit_Import(
        self,
        node: ast.Import,
    ) -> None:

        for imported in node.names:

            self.file_index.imports.append(
                ImportReference(
                    file_path=self.file_index.file_path,
                    source_module=self.file_index.module,
                    imported_module=imported.name,
                    alias=imported.asname,
                    line_number=node.lineno,
                    scope_symbol_id=(
                        self._current_symbol_id()
                    ),
                    import_type="import",
                )
            )

    def visit_ImportFrom(
        self,
        node: ast.ImportFrom,
    ) -> None:

        for imported in node.names:

            self.file_index.imports.append(
                ImportReference(
                    file_path=self.file_index.file_path,
                    source_module=self.file_index.module,
                    imported_module=node.module,
                    imported_name=imported.name,
                    alias=imported.asname,
                    relative_level=node.level,
                    line_number=node.lineno,
                    scope_symbol_id=(
                        self._current_symbol_id()
                    ),
                    import_type="from_import",
                )
            )

    def visit_Call(
        self,
        node: ast.Call,
    ) -> None:

        self.file_index.calls.append(
            CallReference(
                file_path=self.file_index.file_path,
                source_module=self.file_index.module,
                caller_symbol_id=(
                    self._current_symbol_id()
                ),
                callee_expression=(
                    _expression_name(node.func)
                ),
                line_number=node.lineno,
                column=node.col_offset,
                positional_argument_count=(
                    len(node.args)
                ),
                keyword_argument_count=(
                    len(node.keywords)
                ),
            )
        )

        self.generic_visit(node)


def _index_python_file(
    path: Path,
    root: Path,
) -> SourceFileIndex:

    relative_path = path.relative_to(
        root
    ).as_posix()

    if not _is_safe_path(path, root):
        raise ValueError("Unsafe source path")

    with path.open("rb") as file:
        raw = file.read(MAX_FILE_BYTES + 1)

    if len(raw) > MAX_FILE_BYTES:
        raise ValueError("Source file exceeds size limit")

    encoding, _ = tokenize.detect_encoding(
        io.BytesIO(raw).readline
    )

    source = raw.decode(encoding)

    tree = ast.parse(
        source,
        filename=relative_path,
    )

    for count, _ in enumerate(
        ast.walk(tree),
        start=1,
    ):

        if count > MAX_AST_NODES:
            raise ValueError(
                "AST node limit exceeded"
            )

    file_index = SourceFileIndex(
        file_path=relative_path,
        module=_module_name(relative_path),
        language="python",
        line_count=len(source.splitlines()),
    )

    visitor = PythonIndexVisitor(file_index)

    visitor.visit(tree)

    return file_index


def build_repository_index(
    workspace: RepositoryWorkspace,
) -> RepositoryIndex:
    """Build a bounded repository-wide Python index."""

    result = RepositoryIndex()

    try:

        root = Path(
            workspace.workspace_path
        ).resolve(strict=True)

    except (OSError, RuntimeError):

        result.warnings.append(
            "Repository workspace is unavailable."
        )

        return result

    if not root.is_dir():

        result.warnings.append(
            "Repository workspace is not a directory."
        )

        return result

    deadline = (
        time.monotonic()
        + MAX_INDEX_SECONDS
    )

    directory_count = 0
    total_records = 0

    def on_walk_error(error: OSError) -> None:

        result.warnings.append(
            "A repository directory could not be inspected."
        )

    logger.info(
        "Repository intelligence indexing started."
    )

    stop = False

    for current_root, directories, files in os.walk(
        root,
        topdown=True,
        followlinks=False,
        onerror=on_walk_error,
    ):

        if time.monotonic() >= deadline:

            result.warnings.append(
                "Repository indexing time budget reached."
            )

            break

        directory_count += 1

        if directory_count > MAX_DIRECTORIES:

            result.warnings.append(
                "Directory traversal limit reached."
            )

            break

        current_path = Path(current_root)

        safe_directories = []

        for directory in sorted(directories):

            if directory.lower() in IGNORED_DIRECTORIES:
                continue

            if not _is_safe_path(
                current_path / directory,
                root,
            ):

                result.warnings.append(
                    "Unsafe or inaccessible directory skipped."
                )

                continue

            safe_directories.append(directory)

        directories[:] = safe_directories

        for filename in sorted(files):

            if time.monotonic() >= deadline:

                result.warnings.append(
                    "Repository indexing time budget reached."
                )

                stop = True
                break

            path = current_path / filename

            if path.suffix.lower() != ".py":
                continue

            if result.discovered_files >= MAX_SOURCE_FILES:

                result.warnings.append(
                    "Python source file limit reached."
                )

                stop = True
                break

            result.discovered_files += 1

            relative_path = path.relative_to(
                root
            ).as_posix()

            try:

                if not _is_safe_path(path, root):
                    raise ValueError("Unsafe source path")

                if not path.is_file():
                    raise ValueError("Not a regular file")

                if path.stat().st_size > MAX_FILE_BYTES:
                    raise ValueError("Source size limit exceeded")

                indexed_file = _index_python_file(
                    path,
                    root,
                )

                record_count = (
                    len(indexed_file.symbols)
                    + len(indexed_file.imports)
                    + len(indexed_file.calls)
                )

                if (
                    total_records + record_count
                    > MAX_TOTAL_RECORDS
                ):

                    result.skipped_files += 1

                    result.warnings.append(
                        "Repository index record limit reached."
                    )

                    stop = True
                    break

                result.files.append(indexed_file)

                result.indexed_files += 1

                total_records += record_count

            except SyntaxError as error:

                result.skipped_files += 1

                result.warnings.append(
                    f"Python parsing failed: "
                    f"{relative_path}, "
                    f"line {error.lineno}."
                )

            except Exception as error:

                result.skipped_files += 1

                result.warnings.append(
                    f"Source indexing failed: "
                    f"{relative_path} "
                    f"({type(error).__name__})."
                )

        if stop:
            break

    if result.discovered_files == 0:

        result.warnings.append(
            "No supported Python source files discovered."
        )

    result.warnings.append(
        "Repository indexing currently supports Python only."
    )

    result.warnings.append(
        "Module names are repository-relative candidates. "
        "Runtime import paths are not yet resolved."
    )

    result.warnings.append(
        "Call references are syntactic observations, "
        "not verified runtime call relationships."
    )

    result.warnings = list(
        dict.fromkeys(result.warnings)
    )

    logger.info(
        "Repository indexing completed: "
        "discovered=%d indexed=%d skipped=%d "
        "symbols=%d imports=%d calls=%d",
        result.discovered_files,
        result.indexed_files,
        result.skipped_files,
        result.symbol_count,
        result.import_count,
        result.call_count,
    )

    return result
