
"""Bounded interprocedural Python taint analysis."""

import ast
import logging
import time
import tokenize

from dataclasses import dataclass
from pathlib import Path

from pydantic import BaseModel, Field

from src.analysis.models import Finding, SourceLocation
from src.intelligence.models import RepositoryIndex
from src.intelligence.graph import RepositoryGraph


logger = logging.getLogger(__name__)

MAX_FILE_BYTES = 1_000_000
MAX_CALL_DEPTH = 8
MAX_TRACE_LENGTH = 30
MAX_ANALYSIS_STEPS = 100_000
MAX_ANALYSIS_SECONDS = 60
MAX_FINDINGS = 500


COMMAND_SINKS = {
    "os.system",
    "os.popen",
    "subprocess.getoutput",
    "subprocess.getstatusoutput",
}


SUBPROCESS_SINKS = {
    "subprocess.run",
    "subprocess.Popen",
    "subprocess.call",
    "subprocess.check_call",
    "subprocess.check_output",
}


REQUEST_SOURCES = {
    "input",
    "builtins.input",

    # Generic request expressions
    "request.args.get",
    "request.form.get",
    "request.values.get",
    "request.cookies.get",
    "request.headers.get",
    "request.get_json",
    "request.json",
    "request.data",
    "request.query_params.get",

    # Canonical Flask request expressions
    "flask.request.args.get",
    "flask.request.form.get",
    "flask.request.values.get",
    "flask.request.cookies.get",
    "flask.request.headers.get",
    "flask.request.get_json",
    "flask.request.json",
    "flask.request.data",
    "flask.request.get_data",
}


REQUEST_CONTAINERS = {
    "request.args",
    "request.form",
    "request.values",
    "request.cookies",
    "request.headers",
    "request.GET",
    "request.POST",
    "request.query_params",

    # Canonical Flask request containers
    "flask.request.args",
    "flask.request.form",
    "flask.request.values",
    "flask.request.cookies",
    "flask.request.headers",
}


class DataFlowResult(BaseModel):

    findings: list[Finding] = Field(
        default_factory=list
    )

    warnings: list[str] = Field(
        default_factory=list
    )

    analyzed_functions: int = 0
    analysis_steps: int = 0


@dataclass(frozen=True)
class TraceStep:

    file_path: str
    line: int
    symbol: str
    operation: str


Trace = tuple[TraceStep, ...]


@dataclass
class FunctionRecord:

    symbol_id: str
    file_path: str
    qualified_name: str

    node: ast.FunctionDef | ast.AsyncFunctionDef


def _expression_name(node: ast.AST) -> str:

    if isinstance(node, ast.Name):
        return node.id

    if isinstance(node, ast.Attribute):

        parent = _expression_name(node.value)

        if parent:
            return f"{parent}.{node.attr}"

    return ""


def _merge_traces(*traces: Trace) -> Trace:

    result = []

    for trace in traces:

        for step in trace:

            if step not in result:
                result.append(step)

            if len(result) >= MAX_TRACE_LENGTH:
                return tuple(result)

    return tuple(result)


class AnalysisLimitReached(Exception):
    pass


class DataFlowAnalyzer:

    def __init__(
        self,
        workspace_path: Path,
        index: RepositoryIndex,
        repository_graph: RepositoryGraph,
    ):

        self.root = workspace_path.resolve()

        self.index = index
        self.graph = repository_graph.graph

        self.result = DataFlowResult()

        self.functions = {}
        self.aliases = {}
        self.call_targets = {}

        self.finding_keys = set()

        self.deadline = (
            time.monotonic()
            + MAX_ANALYSIS_SECONDS
        )

    def _tick(self):

        self.result.analysis_steps += 1

        if (
            self.result.analysis_steps
            > MAX_ANALYSIS_STEPS
            or time.monotonic() > self.deadline
        ):

            raise AnalysisLimitReached(
                "Data-flow analysis budget exhausted."
            )

    def _safe_source(
        self,
        relative_path: str,
    ) -> Path:

        relative = Path(relative_path)

        if relative.is_absolute() or ".." in relative.parts:

            raise ValueError(
                "Unsafe repository path."
            )

        current = self.root

        for part in relative.parts:

            current = current / part

            if current.is_symlink():

                raise ValueError(
                    "Symbolic links are not supported."
                )

            if (
                hasattr(current, "is_junction")
                and current.is_junction()
            ):

                raise ValueError(
                    "Junctions are not supported."
                )

        resolved = current.resolve()

        resolved.relative_to(self.root)

        if not resolved.is_file():

            raise ValueError(
                "Source file is unavailable."
            )

        if resolved.stat().st_size > MAX_FILE_BYTES:

            raise ValueError(
                "Source file exceeds size limit."
            )

        return resolved

    def _prepare(self):

        for file in self.index.files:

            self._tick()

            if file.language.lower() != "python":
                continue

            try:

                path = self._safe_source(
                    file.file_path
                )

                with tokenize.open(path) as stream:

                    source = stream.read(
                        MAX_FILE_BYTES + 1
                    )

                if len(source) > MAX_FILE_BYTES:

                    raise ValueError(
                        "Source size limit exceeded."
                    )

                tree = ast.parse(source)

            except (
                OSError,
                SyntaxError,
                UnicodeError,
                ValueError,
            ):

                self.result.warnings.append(
                    f"Data-flow indexing skipped: "
                    f"{file.file_path}"
                )

                continue

            definitions = {
                (node.name, node.lineno): node
                for node in ast.walk(tree)
                if isinstance(
                    node,
                    (
                        ast.FunctionDef,
                        ast.AsyncFunctionDef,
                    ),
                )
            }

            for symbol in file.symbols:

                node = definitions.get(
                    (
                        symbol.name,
                        symbol.line_start,
                    )
                )

                if node is None:
                    continue

                self.functions[symbol.symbol_id] = (
                    FunctionRecord(
                        symbol_id=symbol.symbol_id,
                        file_path=file.file_path,
                        qualified_name=symbol.qualified_name,
                        node=node,
                    )
                )

            aliases = {}

            for reference in file.imports:

                if reference.scope_symbol_id is not None:
                    continue

                if reference.relative_level:
                    continue

                module = reference.imported_module

                if not module:
                    continue

                if reference.import_type == "import":

                    alias = (
                        reference.alias
                        or module.split(".")[0]
                    )

                    aliases[alias] = (
                        module
                        if reference.alias
                        else alias
                    )

                elif (
                    reference.imported_name
                    and reference.imported_name != "*"
                ):

                    alias = (
                        reference.alias
                        or reference.imported_name
                    )

                    aliases[alias] = (
                        f"{module}."
                        f"{reference.imported_name}"
                    )

            self.aliases[file.file_path] = aliases

        for source, target, attributes in self.graph.edges(
            data=True
        ):

            self._tick()

            if attributes.get("relationship") != "calls":
                continue

            key = (
                source,
                attributes.get("line_number"),
                attributes.get("column"),
            )

            self.call_targets.setdefault(
                key,
                set(),
            ).add(target)

    def _canonical_name(
        self,
        node: ast.AST,
        function: FunctionRecord,
    ) -> str:

        name = _expression_name(node)

        if not name:
            return ""

        head, *tail = name.split(".")

        aliases = self.aliases.get(
            function.file_path,
            {},
        )

        return ".".join(
            [aliases.get(head, head)] + tail
        )

    def _step(
        self,
        function: FunctionRecord,
        node: ast.AST,
        operation: str,
    ) -> TraceStep:

        return TraceStep(
            file_path=function.file_path,
            line=getattr(node, "lineno", 1),
            symbol=function.qualified_name,
            operation=operation,
        )

    def _report(
        self,
        function: FunctionRecord,
        node: ast.Call,
        sink: str,
        trace: Trace,
    ):

        key = (
            function.file_path,
            node.lineno,
            node.col_offset,
            sink,
        )

        if key in self.finding_keys:
            return

        if len(self.result.findings) >= MAX_FINDINGS:

            raise AnalysisLimitReached(
                "Data-flow finding limit reached."
            )

        self.finding_keys.add(key)

        complete_trace = _merge_traces(
            trace,
            (
                self._step(
                    function,
                    node,
                    f"Potential command execution: {sink}",
                ),
            ),
        )

        evidence = "\n".join(
            f"{step.file_path}:{step.line} "
            f"[{step.symbol}] {step.operation}"
            for step in complete_trace
        )

        self.result.findings.append(
            Finding(
                category="security",
                severity="high",
                confidence="medium",
                title="Potential command injection",
                description=(
                    "A modeled untrusted input may reach "
                    "a command execution operation."
                ),
                file_path=function.file_path,
                line_start=node.lineno,
                line_end=getattr(
                    node,
                    "end_lineno",
                    node.lineno,
                ),
                rule_id="spotlight.python.command-taint",
                analyzer="spotlight-dataflow",
                cwe_ids=["CWE-78"],
                language="python",
                affected_symbol=function.qualified_name,
                evidence=evidence,
                related_locations=[
                    SourceLocation(
                        file_path=step.file_path,
                        line_start=step.line,
                        line_end=step.line,
                        symbol=step.symbol,
                        relationship=step.operation,
                    )
                    for step in complete_trace
                ],
                root_cause_candidate=(
                    "Untrusted data reaching a modeled "
                    "shell execution sink."
                ),
                remediation_hint=(
                    "Avoid shell interpretation and use "
                    "validated arguments with an appropriate "
                    "allowlist where required."
                ),
                expected_behavior=(
                    "Untrusted input must not control "
                    "unintended command execution."
                ),
                verification_status="unverified",
            )
        )

    def _evaluate(
        self,
        node: ast.AST | None,
        env: dict[str, Trace],
        function: FunctionRecord,
        stack: tuple[str, ...],
    ) -> Trace:

        self._tick()

        if node is None:
            return ()

        if isinstance(node, ast.Constant):
            return ()

        if isinstance(node, ast.Name):
            return env.get(node.id, ())

        if isinstance(node, ast.Attribute):

            name = self._canonical_name(
                node,
                function,
            )

            if name in REQUEST_SOURCES:

                return (
                    self._step(
                        function,
                        node,
                        f"Untrusted source: {name}",
                    ),
                )

            return self._evaluate(
                node.value,
                env,
                function,
                stack,
            )

        if isinstance(node, ast.Subscript):

            name = self._canonical_name(
                node.value,
                function,
            )

            if name in REQUEST_CONTAINERS:

                return (
                    self._step(
                        function,
                        node,
                        f"Untrusted source: {name}",
                    ),
                )

        if isinstance(node, ast.Call):

            return self._evaluate_call(
                node,
                env,
                function,
                stack,
            )

        if isinstance(
            node,
            (
                ast.Lambda,
                ast.ListComp,
                ast.SetComp,
                ast.DictComp,
                ast.GeneratorExp,
            ),
        ):

            # These scopes require separate modeling.
            return ()

        return _merge_traces(
            *[
                self._evaluate(
                    child,
                    env,
                    function,
                    stack,
                )
                for child in ast.iter_child_nodes(node)
            ]
        )

    def _evaluate_call(
        self,
        node: ast.Call,
        env: dict[str, Trace],
        function: FunctionRecord,
        stack: tuple[str, ...],
    ) -> Trace:

        name = self._canonical_name(
            node.func,
            function,
        )

        arguments = [
            self._evaluate(
                argument,
                env,
                function,
                stack,
            )
            for argument in node.args
        ]

        keywords = {
            keyword.arg: self._evaluate(
                keyword.value,
                env,
                function,
                stack,
            )
            for keyword in node.keywords
        }

        if name in REQUEST_SOURCES:

            return (
                self._step(
                    function,
                    node,
                    f"Untrusted source: {name}",
                ),
            )

        command_trace = (
            arguments[0]
            if arguments
            else keywords.get("args", ())
        )

        is_sink = name in COMMAND_SINKS

        if name in SUBPROCESS_SINKS:

            shell = next(
                (
                    keyword.value
                    for keyword in node.keywords
                    if keyword.arg == "shell"
                ),
                None,
            )

            is_sink = (
                isinstance(shell, ast.Constant)
                and shell.value is True
            )

        if is_sink and command_trace:

            self._report(
                function,
                node,
                name,
                command_trace,
            )

        key = (
            function.symbol_id,
            node.lineno,
            node.col_offset,
        )

        targets = self.call_targets.get(
            key,
            set(),
        )

        if len(targets) == 1:

            target_id = next(iter(targets))

            target = self.functions.get(
                target_id
            )

            if target is not None:

                if (
                    target_id in stack
                    or len(stack) >= MAX_CALL_DEPTH
                ):

                    self.result.warnings.append(
                        "Recursive or depth-limited "
                        "function propagation omitted."
                    )

                    return _merge_traces(
                        *arguments,
                        *keywords.values(),
                    )

                # Ordinary function argument binding.
                # Method receiver binding and unpacked
                # arguments require additional modeling.

                if (
                    isinstance(node.func, ast.Attribute)
                    and _expression_name(
                        node.func.value
                    ) in {"self", "cls"}
                ):

                    return _merge_traces(
                        *arguments,
                        *keywords.values(),
                    )

                parameters = (
                    target.node.args.posonlyargs
                    + target.node.args.args
                )

                target_env = {}

                for parameter, trace in zip(
                    parameters,
                    arguments,
                ):

                    if trace:

                        target_env[parameter.arg] = (
                            _merge_traces(
                                trace,
                                (
                                    self._step(
                                        function,
                                        node,
                                        "Argument propagated to "
                                        f"{target.qualified_name}",
                                    ),
                                ),
                            )
                        )

                for parameter in (
                    parameters
                    + target.node.args.kwonlyargs
                ):

                    trace = keywords.get(
                        parameter.arg,
                        (),
                    )

                    if trace:

                        target_env[parameter.arg] = (
                            _merge_traces(
                                trace,
                                (
                                    self._step(
                                        function,
                                        node,
                                        "Keyword argument propagated to "
                                        f"{target.qualified_name}",
                                    ),
                                ),
                            )
                        )

                returned = self._execute_function(
                    target,
                    target_env,
                    stack,
                )

                if returned:

                    return _merge_traces(
                        returned,
                        (
                            self._step(
                                function,
                                node,
                                "Return value propagated from "
                                f"{target.qualified_name}",
                            ),
                        ),
                    )

                return ()

        # Unknown calls conservatively propagate input
        # taint. No sanitizer is automatically trusted.

        receiver = ()

        if isinstance(node.func, ast.Attribute):

            receiver = self._evaluate(
                node.func.value,
                env,
                function,
                stack,
            )

        return _merge_traces(
            receiver,
            *arguments,
            *keywords.values(),
        )

    def _assign(
        self,
        target: ast.AST,
        trace: Trace,
        env: dict[str, Trace],
        function: FunctionRecord,
    ):

        if isinstance(target, ast.Name):

            env[target.id] = (
                _merge_traces(
                    trace,
                    (
                        self._step(
                            function,
                            target,
                            f"Assigned to {target.id}",
                        ),
                    ),
                )
                if trace
                else ()
            )

        elif isinstance(
            target,
            (ast.Tuple, ast.List),
        ):

            for element in target.elts:

                self._assign(
                    element,
                    trace,
                    env,
                    function,
                )

    def _merge_environments(
        self,
        destination: dict[str, Trace],
        *branches: dict[str, Trace],
    ):

        names = set().union(
            *(branch.keys() for branch in branches)
        )

        for name in names:

            destination[name] = _merge_traces(
                *[
                    branch.get(name, ())
                    for branch in branches
                ]
            )

    def _execute_block(
        self,
        statements: list[ast.stmt],
        env: dict[str, Trace],
        function: FunctionRecord,
        stack: tuple[str, ...],
    ) -> Trace:

        returns = ()

        for statement in statements:

            self._tick()

            if isinstance(statement, ast.Assign):

                trace = self._evaluate(
                    statement.value,
                    env,
                    function,
                    stack,
                )

                for target in statement.targets:

                    self._assign(
                        target,
                        trace,
                        env,
                        function,
                    )

            elif isinstance(
                statement,
                ast.AnnAssign,
            ):

                trace = self._evaluate(
                    statement.value,
                    env,
                    function,
                    stack,
                )

                self._assign(
                    statement.target,
                    trace,
                    env,
                    function,
                )

            elif isinstance(
                statement,
                ast.AugAssign,
            ):

                trace = _merge_traces(
                    self._evaluate(
                        statement.target,
                        env,
                        function,
                        stack,
                    ),
                    self._evaluate(
                        statement.value,
                        env,
                        function,
                        stack,
                    ),
                )

                self._assign(
                    statement.target,
                    trace,
                    env,
                    function,
                )

            elif isinstance(statement, ast.Return):

                trace = self._evaluate(
                    statement.value,
                    env,
                    function,
                    stack,
                )

                return _merge_traces(
                    returns,
                    trace,
                )

            elif isinstance(statement, ast.Expr):

                self._evaluate(
                    statement.value,
                    env,
                    function,
                    stack,
                )

            elif isinstance(statement, ast.If):

                self._evaluate(
                    statement.test,
                    env,
                    function,
                    stack,
                )

                left = dict(env)
                right = dict(env)

                returns = _merge_traces(
                    returns,
                    self._execute_block(
                        statement.body,
                        left,
                        function,
                        stack,
                    ),
                    self._execute_block(
                        statement.orelse,
                        right,
                        function,
                        stack,
                    ),
                )

                self._merge_environments(
                    env,
                    left,
                    right,
                )

            elif isinstance(
                statement,
                (ast.For, ast.AsyncFor, ast.While),
            ):

                branch = dict(env)

                if isinstance(statement, ast.While):

                    self._evaluate(
                        statement.test,
                        branch,
                        function,
                        stack,
                    )

                else:

                    trace = self._evaluate(
                        statement.iter,
                        branch,
                        function,
                        stack,
                    )

                    self._assign(
                        statement.target,
                        trace,
                        branch,
                        function,
                    )

                returns = _merge_traces(
                    returns,
                    self._execute_block(
                        statement.body,
                        branch,
                        function,
                        stack,
                    ),
                )

                self._merge_environments(
                    env,
                    dict(env),
                    branch,
                )

                returns = _merge_traces(
                    returns,
                    self._execute_block(
                        statement.orelse,
                        env,
                        function,
                        stack,
                    ),
                )

            elif isinstance(
                statement,
                (ast.With, ast.AsyncWith),
            ):

                for item in statement.items:

                    trace = self._evaluate(
                        item.context_expr,
                        env,
                        function,
                        stack,
                    )

                    if item.optional_vars:

                        self._assign(
                            item.optional_vars,
                            trace,
                            env,
                            function,
                        )

                returns = _merge_traces(
                    returns,
                    self._execute_block(
                        statement.body,
                        env,
                        function,
                        stack,
                    ),
                )

            elif isinstance(statement, ast.Raise):

                self._evaluate(
                    statement.exc,
                    env,
                    function,
                    stack,
                )

                break

        return returns

    def _execute_function(
        self,
        function: FunctionRecord,
        env: dict[str, Trace],
        stack: tuple[str, ...],
    ) -> Trace:

        self._tick()

        self.result.analyzed_functions += 1

        return self._execute_block(
            function.node.body,
            dict(env),
            function,
            stack + (function.symbol_id,),
        )

    def analyze(self) -> DataFlowResult:

        try:

            self._prepare()

            for function in self.functions.values():

                self._execute_function(
                    function,
                    {},
                    (),
                )

        except AnalysisLimitReached as error:

            self.result.warnings.append(
                str(error)
            )

        self.result.warnings.extend([
            "Data-flow findings are potential "
            "vulnerabilities, not confirmed exploits.",

            "Only selected Python request sources "
            "and command execution sinks are modeled.",

            "Branch merging is conservative; loops "
            "are approximated using one iteration.",

            "Exception handling, complex argument "
            "binding, globals, object fields, dynamic "
            "dispatch and module-level execution "
            "are not fully modeled.",

            "Sanitizer effectiveness is not verified; "
            "unknown transformations retain taint.",

            "Analysis is bounded and may miss "
            "additional vulnerability paths.",
        ])

        self.result.warnings = list(
            dict.fromkeys(self.result.warnings)
        )

        logger.info(
            "Data-flow analysis completed: "
            "findings=%d function_evaluations=%d steps=%d",
            len(self.result.findings),
            self.result.analyzed_functions,
            self.result.analysis_steps,
        )

        return self.result


def run_dataflow_analysis(
    workspace,
    repository_index: RepositoryIndex,
    repository_graph: RepositoryGraph,
) -> DataFlowResult:

    analyzer = DataFlowAnalyzer(
        Path(workspace.workspace_path),
        repository_index,
        repository_graph,
    )

    return analyzer.analyze()
