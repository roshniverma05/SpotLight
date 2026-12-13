
"""Bounded static code-quality and maintainability analysis."""

import ast
import logging
import os
import time

from pathlib import Path

import lizard

from src.analysis.models import AnalysisResult, Finding
from src.models.repository import RepositoryWorkspace


logger = logging.getLogger(__name__)


COMPLEXITY_THRESHOLD = 15
FUNCTION_LENGTH_THRESHOLD = 100
PARAMETER_THRESHOLD = 6
NESTING_THRESHOLD = 4

MAX_FILE_BYTES = 1_000_000
MAX_SOURCE_FILES = 5000
MAX_DIRECTORIES = 5000
MAX_FINDINGS = 5000
MAX_SCAN_SECONDS = 120


SUPPORTED_EXTENSIONS = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".java",
    ".go",
    ".rs",
    ".c",
    ".h",
    ".cpp",
    ".cc",
    ".cxx",
}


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


CONTROL_FLOW_NODES = (
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.Try,
    ast.With,
    ast.AsyncWith,
    ast.Match,
)

if hasattr(ast, "TryStar"):
    CONTROL_FLOW_NODES += (ast.TryStar,)


FUNCTION_NODES = (
    ast.FunctionDef,
    ast.AsyncFunctionDef,
)


def _is_safe_path(
    path: Path,
    workspace_path: Path,
) -> bool:
    """Reject filesystem links and external paths."""

    try:
        relative = path.relative_to(workspace_path)

        current = workspace_path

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

        path.resolve(strict=True).relative_to(
            workspace_path
        )

        return True

    except (OSError, ValueError, RuntimeError):
        return False


def _iter_source_files(
    workspace_path: Path,
    warnings: list[str],
    deadline: float,
):
    """Discover supported files using bounded traversal."""

    directory_count = 0
    file_count = 0

    def on_walk_error(error: OSError) -> None:
        warnings.append(
            "A repository directory could not be inspected."
        )

    for root, directories, files in os.walk(
        workspace_path,
        topdown=True,
        followlinks=False,
        onerror=on_walk_error,
    ):
        if time.monotonic() >= deadline:
            warnings.append(
                "Code-quality discovery reached its time limit."
            )
            return

        directory_count += 1

        if directory_count > MAX_DIRECTORIES:
            warnings.append(
                "Code-quality directory traversal limit reached."
            )
            return

        root_path = Path(root)

        safe_directories = []

        for directory in sorted(directories):

            if directory.lower() in IGNORED_DIRECTORIES:
                continue

            path = root_path / directory

            if not _is_safe_path(path, workspace_path):
                warnings.append(
                    "An unsafe or inaccessible directory "
                    "was skipped during code-quality analysis."
                )
                continue

            safe_directories.append(directory)

        directories[:] = safe_directories

        for filename in sorted(files):

            if time.monotonic() >= deadline:
                warnings.append(
                    "Code-quality discovery reached its time limit."
                )
                return

            path = root_path / filename

            if path.suffix.lower() not in SUPPORTED_EXTENSIONS:
                continue

            if file_count >= MAX_SOURCE_FILES:
                warnings.append(
                    "Code-quality source file limit reached."
                )
                return

            if not _is_safe_path(path, workspace_path):
                warnings.append(
                    "An unsafe or inaccessible source path "
                    "was skipped."
                )
                continue

            try:
                if not path.is_file():
                    continue

                if path.stat().st_size > MAX_FILE_BYTES:
                    warnings.append(
                        "Oversized source file skipped: "
                        + path.relative_to(
                            workspace_path
                        ).as_posix()
                    )
                    continue

            except OSError:
                warnings.append(
                    "A source file could not be inspected."
                )
                continue

            file_count += 1

            yield path


def _metric_finding(
    *,
    file_path: str,
    function_name: str,
    line_start: int | None,
    line_end: int | None,
    rule_id: str,
    title: str,
    metric_name: str,
    value: int,
    threshold: int,
    severity: str,
    recommendation: str,
    analyzer: str,
) -> Finding:
    """Create a normalized maintainability finding."""

    return Finding(
        category="code_quality",
        severity=severity,
        title=title,
        description=(
            f"Function '{function_name}' has "
            f"{metric_name.lower()} of {value}, "
            f"exceeding the configured threshold "
            f"of {threshold}. {recommendation}"
        ),
        file_path=file_path,
        line_start=line_start,
        line_end=line_end,
        rule_id=rule_id,
        analyzer=analyzer,
        evidence=(
            f"Function: {function_name}\n"
            f"{metric_name}: {value}\n"
            f"Threshold: {threshold}"
        ),
    )


def _analyze_lizard(
    source: str,
    relative_path: str,
) -> list[Finding]:
    """Analyze function metrics without executing source code."""

    findings: list[Finding] = []

    file_info = lizard.analyze_file.analyze_source_code(
        relative_path,
        source,
    )

    total_lines = len(source.splitlines())

    for function in file_info.function_list:

        function_name = str(
            function.name
        )[:250]

        line_start = getattr(
            function,
            "start_line",
            None,
        )

        line_end = getattr(
            function,
            "end_line",
            None,
        )

        if not (
            isinstance(line_start, int)
            and 1 <= line_start <= total_lines
        ):
            line_start = None

        if not (
            isinstance(line_end, int)
            and line_start is not None
            and line_start <= line_end <= total_lines
        ):
            line_end = None

        complexity = function.cyclomatic_complexity
        length = function.nloc
        parameters = function.parameter_count

        location = {
            "file_path": relative_path,
            "function_name": function_name,
            "line_start": line_start,
            "line_end": line_end,
            "analyzer": "lizard",
        }

        if complexity > COMPLEXITY_THRESHOLD:

            findings.append(
                _metric_finding(
                    **location,
                    rule_id="high-cyclomatic-complexity",
                    title="High cyclomatic complexity",
                    metric_name="Cyclomatic complexity",
                    value=complexity,
                    threshold=COMPLEXITY_THRESHOLD,
                    severity=(
                        "high"
                        if complexity >= 30
                        else "medium"
                    ),
                    recommendation=(
                        "Review decision paths, separate "
                        "independent responsibilities and "
                        "preserve behavior with regression tests."
                    ),
                )
            )

        if length > FUNCTION_LENGTH_THRESHOLD:

            findings.append(
                _metric_finding(
                    **location,
                    rule_id="long-function",
                    title="Long function",
                    metric_name="Non-comment lines",
                    value=length,
                    threshold=FUNCTION_LENGTH_THRESHOLD,
                    severity=(
                        "medium"
                        if length >= 200
                        else "low"
                    ),
                    recommendation=(
                        "Review whether cohesive operations "
                        "can be extracted into smaller functions "
                        "without changing behavior."
                    ),
                )
            )

        if parameters > PARAMETER_THRESHOLD:

            findings.append(
                _metric_finding(
                    **location,
                    rule_id="too-many-parameters",
                    title="Too many function parameters",
                    metric_name="Parameter count",
                    value=parameters,
                    threshold=PARAMETER_THRESHOLD,
                    severity=(
                        "medium"
                        if parameters >= 12
                        else "low"
                    ),
                    recommendation=(
                        "Review whether related parameters "
                        "can be grouped into meaningful objects. "
                        "Preserve existing public interfaces."
                    ),
                )
            )

    return findings


def _measure_nesting(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
) -> tuple[int, int]:
    """Measure nested control flow within one function."""

    maximum_depth = 0
    deepest_line = function.lineno

    stack = [
        (statement, 0)
        for statement in reversed(function.body)
    ]

    while stack:

        node, depth = stack.pop()

        # Nested functions and classes have independent scopes.
        if isinstance(
            node,
            FUNCTION_NODES + (ast.ClassDef, ast.Lambda),
        ):
            continue

        if isinstance(node, CONTROL_FLOW_NODES):

            depth += 1

            if depth > maximum_depth:
                maximum_depth = depth
                deepest_line = getattr(
                    node,
                    "lineno",
                    function.lineno,
                )

        children = list(ast.iter_child_nodes(node))

        # An elif is another branch of the same conditional,
        # rather than an additional nested conditional.
        elif_node = None

        if (
            isinstance(node, ast.If)
            and len(node.orelse) == 1
            and isinstance(node.orelse[0], ast.If)
            and node.orelse[0].col_offset == node.col_offset
        ):
            elif_node = node.orelse[0]

        for child in reversed(children):

            child_depth = depth

            if child is elif_node:
                child_depth = max(0, depth - 1)

            stack.append(
                (child, child_depth)
            )

    return maximum_depth, deepest_line


def _analyze_python_ast(
    source: str,
    relative_path: str,
) -> list[Finding]:
    """Inspect Python structure using the standard-library AST."""

    findings: list[Finding] = []

    tree = ast.parse(
        source,
        filename=relative_path,
    )

    for node in ast.walk(tree):

        if not isinstance(node, FUNCTION_NODES):
            continue

        depth, deepest_line = _measure_nesting(node)

        if depth <= NESTING_THRESHOLD:
            continue

        findings.append(
            Finding(
                category="code_quality",
                severity=(
                    "medium"
                    if depth >= 7
                    else "low"
                ),
                title="Excessive control-flow nesting",
                description=(
                    f"Function '{node.name}' has a "
                    f"control-flow nesting depth of {depth}, "
                    f"exceeding the configured threshold "
                    f"of {NESTING_THRESHOLD}. "
                    "Review guard clauses, independent "
                    "responsibilities and simpler control flow."
                ),
                file_path=relative_path,
                line_start=node.lineno,
                line_end=node.end_lineno,
                rule_id="excessive-control-flow-nesting",
                analyzer="python-ast",
                evidence=(
                    f"Function: {node.name}\n"
                    f"Maximum nesting depth: {depth}\n"
                    f"Deepest control-flow line: {deepest_line}\n"
                    f"Threshold: {NESTING_THRESHOLD}"
                ),
            )
        )

    return findings


def run_code_quality_analysis(
    workspace: RepositoryWorkspace,
) -> AnalysisResult:
    """Run Lizard and Python AST maintainability analysis."""

    result = AnalysisResult()

    try:
        workspace_path = Path(
            workspace.workspace_path
        ).resolve(strict=True)

    except (OSError, RuntimeError):
        return AnalysisResult(
            warnings=[
                "Code-quality analysis skipped: "
                "repository workspace is unavailable."
            ]
        )

    if not workspace_path.is_dir():
        return AnalysisResult(
            warnings=[
                "Code-quality analysis skipped: "
                "repository workspace is unavailable."
            ]
        )

    deadline = time.monotonic() + MAX_SCAN_SECONDS

    discovered_files = 0
    lizard_files = 0
    ast_files = 0

    logger.info("Code-quality analysis started.")

    for source_file in _iter_source_files(
        workspace_path,
        result.warnings,
        deadline,
    ):
        discovered_files += 1

        relative_path = source_file.relative_to(
            workspace_path
        ).as_posix()

        try:
            if not _is_safe_path(
                source_file,
                workspace_path,
            ):
                result.warnings.append(
                    f"Unsafe source path skipped: {relative_path}."
                )
                continue

            with source_file.open("rb") as file:
                raw = file.read(MAX_FILE_BYTES + 1)

            if len(raw) > MAX_FILE_BYTES:
                result.warnings.append(
                    f"Oversized source skipped: {relative_path}."
                )
                continue

            source = raw.decode("utf-8-sig")

        except (OSError, UnicodeError):
            result.warnings.append(
                f"Source could not be decoded or read: "
                f"{relative_path}."
            )
            continue

        file_findings: list[Finding] = []

        try:
            file_findings.extend(
                _analyze_lizard(
                    source,
                    relative_path,
                )
            )

            lizard_files += 1

        except Exception as error:

            result.warnings.append(
                f"Lizard analysis failed for {relative_path}: "
                f"{type(error).__name__}."
            )

        if (
            source_file.suffix.lower() == ".py"
            and time.monotonic() < deadline
        ):
            try:
                file_findings.extend(
                    _analyze_python_ast(
                        source,
                        relative_path,
                    )
                )

                ast_files += 1

            except SyntaxError as error:

                result.warnings.append(
                    f"Python AST parsing failed for "
                    f"{relative_path} at line "
                    f"{error.lineno}. "
                    "Structural coverage is incomplete."
                )

            except Exception as error:

                result.warnings.append(
                    f"Python AST analysis failed for "
                    f"{relative_path}: "
                    f"{type(error).__name__}."
                )

        remaining = MAX_FINDINGS - len(
            result.findings
        )

        if len(file_findings) > remaining:

            result.findings.extend(
                file_findings[:remaining]
            )

            result.warnings.append(
                "Code-quality finding limit reached. "
                "Additional findings were omitted."
            )

            break

        result.findings.extend(file_findings)

        if time.monotonic() >= deadline:

            result.warnings.append(
                "Code-quality analysis reached its time budget. "
                "Coverage may be incomplete."
            )

            break

    if discovered_files == 0:
        result.warnings.append(
            "No supported source files were discovered."
        )

    result.warnings.append(
        f"Code-quality coverage: "
        f"{discovered_files} discovered files, "
        f"{lizard_files} Lizard analyses completed, "
        f"{ast_files} Python AST analyses completed."
    )

    result.warnings.append(
        "Maintainability thresholds are heuristic. "
        "Findings require contextual review and are not "
        "proof of security vulnerabilities or functional defects."
    )

    result.warnings.append(
        "AST-based nesting analysis currently supports "
        "Python only. Cross-file behavior and runtime "
        "correctness are not verified."
    )

    result.warnings = list(
        dict.fromkeys(result.warnings)
    )

    logger.info(
        "Code-quality analysis completed: "
        "discovered=%d lizard=%d ast=%d "
        "findings=%d warnings=%d",
        discovered_files,
        lizard_files,
        ast_files,
        len(result.findings),
        len(result.warnings),
    )

    return result
