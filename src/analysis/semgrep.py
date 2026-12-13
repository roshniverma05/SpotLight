
"""Static security analysis using Semgrep."""

import json
import logging
import os
import shutil
import subprocess
import tempfile

from pathlib import Path

from src.analysis.models import AnalysisResult, Finding
from src.models.repository import RepositoryWorkspace


logger = logging.getLogger(__name__)


SCAN_TIMEOUT = 300
RULE_TIMEOUT = 15
MAX_TARGET_BYTES = 1_000_000
MAX_FINDINGS = 5000
MAX_EVIDENCE_CHARS = 2000
MAX_DESCRIPTION_CHARS = 8000


RULE_CONFIGS = (
    "p/default",
    "p/security-audit",
    "p/owasp-top-ten",
    "p/secrets",
)


EXCLUDED_DIRECTORIES = (
    ".git",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "target",
    ".next",
    "coverage",
    ".idea",
    ".vscode",
)


SEVERITY_MAPPING = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "ERROR": "high",
    "MEDIUM": "medium",
    "WARNING": "medium",
    "LOW": "low",
    "INFO": "info",
    "INVENTORY": "info",
    "EXPERIMENT": "unknown",
}


class SemgrepAnalysisError(Exception):
    """Raised when Semgrep analysis cannot be completed."""


def _normalize_severity(value: object) -> str:
    """Normalize scanner-reported severity."""

    return SEVERITY_MAPPING.get(
        str(value).strip().upper(),
        "unknown",
    )


def _normalize_path(
    raw_path: str,
    workspace_path: Path,
) -> str | None:
    """Return a repository-relative path."""

    if not raw_path:
        return None

    try:
        path = Path(raw_path)

        if not path.is_absolute():
            path = workspace_path / path

        resolved = path.resolve(strict=True)

        relative = resolved.relative_to(
            workspace_path
        )

        if not resolved.is_file():
            return None

        return relative.as_posix()

    except (OSError, ValueError, RuntimeError):
        return None


def _metadata_text(value: object) -> str:
    """Convert rule metadata to readable text."""

    if isinstance(value, list):
        return ", ".join(
            str(item) for item in value
        )

    if value is None:
        return ""

    return str(value)


def _positive_line(value: object) -> int | None:
    """Accept only valid source line numbers."""

    if (
        isinstance(value, int)
        and not isinstance(value, bool)
        and value > 0
    ):
        return value

    return None


def _convert_finding(
    result: dict,
    workspace_path: Path,
) -> Finding | None:
    """Convert a Semgrep result into a normalized finding."""

    relative_path = _normalize_path(
        str(result.get("path", "")),
        workspace_path,
    )

    if relative_path is None:
        return None

    extra = result.get("extra") or {}
    metadata = extra.get("metadata") or {}

    start = result.get("start") or {}
    end = result.get("end") or {}

    severity = _normalize_severity(
        metadata.get("severity")
        or extra.get("severity")
        or "unknown"
    )

    category = str(
        metadata.get("category")
        or "static_analysis"
    )

    message = str(
        extra.get("message")
        or "Potential issue detected by Semgrep."
    )

    rule_id = str(
        result.get("check_id")
        or "unknown-rule"
    )

    description_parts = [message]

    metadata_fields = (
        ("CWE", "cwe"),
        ("OWASP", "owasp"),
        ("Confidence", "confidence"),
        ("Impact", "impact"),
        ("Likelihood", "likelihood"),
        ("Technology", "technology"),
        ("Vulnerability class", "vulnerability_class"),
        ("References", "references"),
    )

    for label, key in metadata_fields:

        value = _metadata_text(
            metadata.get(key)
        )

        if value:
            description_parts.append(
                f"{label}: {value}"
            )

    evidence_parts = [
        f"Rule: {rule_id}",
    ]

    # Do not copy raw matched source code into findings.
    # Matches can contain credentials or other secrets.
    # Source context will be extracted separately by the
    # secure context-management layer.

    line_start = _positive_line(
        start.get("line")
    )

    line_end = _positive_line(
        end.get("line")
    )

    if (
        line_start is not None
        and line_end is not None
        and line_end < line_start
    ):
        line_end = line_start

    if line_start is not None:
        evidence_parts.append(
            f"Location: {relative_path}:{line_start}"
        )

    if metadata.get("confidence"):
        evidence_parts.append(
            "Rule confidence: "
            + _metadata_text(
                metadata["confidence"]
            )
        )

    if metadata.get("cwe"):
        evidence_parts.append(
            "CWE: "
            + _metadata_text(metadata["cwe"])
        )

    if extra.get("dataflow_trace"):
        evidence_parts.append(
            "Scanner reported a data-flow trace."
        )

    return Finding(
        category=category,
        severity=severity,
        title=message[:250],
        description="\n".join(
            description_parts
        )[:MAX_DESCRIPTION_CHARS],
        file_path=relative_path,
        line_start=line_start,
        line_end=line_end,
        rule_id=rule_id,
        analyzer="semgrep",
        evidence="; ".join(
            evidence_parts
        )[:MAX_EVIDENCE_CHARS],
    )


def _check_workspace(
    workspace_path: Path,
) -> None:
    """Reject unsafe filesystem links before scanning."""

    def on_walk_error(error: OSError) -> None:
        raise SemgrepAnalysisError(
            "Repository traversal failed."
        ) from None

    for root, directories, files in os.walk(
        workspace_path,
        topdown=True,
        followlinks=False,
        onerror=on_walk_error,
    ):
        root_path = Path(root)

        for name in directories + files:

            path = root_path / name

            is_junction = getattr(
                path,
                "is_junction",
                None,
            )

            if (
                path.is_symlink()
                or (
                    is_junction is not None
                    and is_junction()
                )
            ):
                raise SemgrepAnalysisError(
                    "Repository contains a symbolic link "
                    "or junction. Semgrep scan blocked "
                    "until safe target isolation is available."
                )

        directories[:] = [
            name
            for name in directories
            if name.lower()
            not in EXCLUDED_DIRECTORIES
        ]


def _coverage_warnings(
    payload: dict,
    returncode: int,
) -> list[str]:
    """Preserve scanner coverage limitations."""

    warnings: list[str] = []

    errors = payload.get("errors") or []

    if errors:

        warnings.append(
            f"Semgrep reported {len(errors)} scanner "
            "errors. Analysis coverage may be incomplete."
        )

        error_types: dict[str, int] = {}

        for error in errors:

            if not isinstance(error, dict):
                continue

            error_type = str(
                error.get("type")
                or "Unknown scanner error"
            )[:150]

            error_types[error_type] = (
                error_types.get(error_type, 0) + 1
            )

        for error_type, count in sorted(
            error_types.items()
        ):
            warnings.append(
                f"Semgrep scanner error: "
                f"{error_type} ({count})."
            )

    paths = payload.get("paths") or {}

    if isinstance(paths, dict):

        scanned = paths.get("scanned")

        if isinstance(scanned, list):

            logger.info(
                "Semgrep scanned files: count=%d",
                len(scanned),
            )

            if not scanned:
                warnings.append(
                    "Semgrep reported no scanned files."
                )

        skipped = paths.get("skipped") or []

        if isinstance(skipped, list) and skipped:
            warnings.append(
                f"Semgrep reported {len(skipped)} "
                "skipped targets."
            )

    skipped_rules = payload.get(
        "skipped_rules"
    ) or []

    if skipped_rules:
        warnings.append(
            f"Semgrep reported {len(skipped_rules)} "
            "skipped rules."
        )

    if returncode != 0:
        warnings.append(
            f"Semgrep returned exit code {returncode}. "
            "Results may be incomplete."
        )

    return warnings


def run_semgrep(
    workspace: RepositoryWorkspace,
) -> AnalysisResult:
    """Run bounded static security analysis."""

    try:
        workspace_path = Path(
            workspace.workspace_path
        ).resolve(strict=True)

    except (OSError, RuntimeError):
        raise SemgrepAnalysisError(
            "Repository workspace is unavailable."
        ) from None

    if not workspace_path.is_dir():
        raise SemgrepAnalysisError(
            "Repository workspace is unavailable."
        )

    executable = shutil.which("semgrep")

    if executable is None:
        raise SemgrepAnalysisError(
            "Semgrep executable was not found."
        )

    _check_workspace(workspace_path)

    environment = os.environ.copy()

    # Prevent accidental use of authenticated Semgrep
    # platform functionality.
    environment.pop("SEMGREP_APP_TOKEN", None)
    environment["SEMGREP_SEND_METRICS"] = "off"

    # Do not pass application credentials to the scanner.
    for name in (
        "GROQ_API_KEY",
        "DEEPSEEK_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "OPENAI_API_KEY",
        "DATABASE_URL",
        "JWT_SECRET_KEY",
        "GITHUB_CLIENT_SECRET",
        "GITHUB_TOKEN_ENCRYPTION_KEY",
        "GITHUB_TOKEN",
        "GH_TOKEN",
    ):
        environment.pop(name, None)

    command = [
        executable,
        "scan",
        "--json",
        "--quiet",
        "--metrics=off",
        "--disable-version-check",
        "--no-git-ignore",
        "--timeout",
        str(RULE_TIMEOUT),
        "--max-target-bytes",
        str(MAX_TARGET_BYTES),
        "--jobs",
        "2",
    ]

    for config in RULE_CONFIGS:
        command.extend([
            "--config",
            config,
        ])

    for directory in EXCLUDED_DIRECTORIES:
        command.extend([
            "--exclude",
            directory,
        ])

    command.append(
        str(workspace_path)
    )

    logger.info(
        "Semgrep analysis started: rule_packs=%d",
        len(RULE_CONFIGS),
    )

    try:
        with tempfile.TemporaryDirectory(
            prefix="spotlight-semgrep-"
        ) as temporary_directory:

            process = subprocess.run(
                command,
                cwd=temporary_directory,
                env=environment,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=SCAN_TIMEOUT,
                check=False,
            )

    except subprocess.TimeoutExpired:
        raise SemgrepAnalysisError(
            "Semgrep analysis exceeded its time limit."
        ) from None

    except OSError:
        raise SemgrepAnalysisError(
            "Failed to start Semgrep."
        ) from None

    if not process.stdout.strip():
        raise SemgrepAnalysisError(
            "Semgrep returned no analysis results."
        )

    try:
        payload = json.loads(
            process.stdout
        )

    except json.JSONDecodeError:
        raise SemgrepAnalysisError(
            "Semgrep returned invalid JSON."
        ) from None

    if not isinstance(payload, dict):
        raise SemgrepAnalysisError(
            "Semgrep returned an invalid result structure."
        )

    raw_findings = payload.get("results")

    if not isinstance(raw_findings, list):
        raise SemgrepAnalysisError(
            "Semgrep did not return a valid findings list."
        )

    warnings = _coverage_warnings(
        payload,
        process.returncode,
    )

    findings: list[Finding] = []
    rejected_findings = 0

    if len(raw_findings) > MAX_FINDINGS:
        warnings.append(
            "Semgrep finding limit reached. "
            "Additional findings were omitted."
        )

    for raw_finding in raw_findings[:MAX_FINDINGS]:

        if not isinstance(raw_finding, dict):
            rejected_findings += 1
            continue

        try:
            finding = _convert_finding(
                raw_finding,
                workspace_path,
            )

        except (
            ValueError,
            TypeError,
            AttributeError,
        ):
            rejected_findings += 1
            continue

        if finding is None:
            rejected_findings += 1
            continue

        findings.append(finding)

    if rejected_findings:
        warnings.append(
            f"{rejected_findings} Semgrep findings "
            "were rejected because their locations "
            "or structures were invalid."
        )

    warnings.append(
        "Semgrep findings are static-analysis candidates, "
        "not proof of exploitability."
    )

    warnings.append(
        "Community Edition rule coverage does not establish "
        "complete cross-file data-flow analysis, business "
        "logic correctness or authorization correctness."
    )

    warnings.append(
        "Repository ignore rules, unsupported languages, "
        "target size limits and scanner timeouts may "
        "restrict analysis coverage."
    )

    logger.info(
        "Semgrep analysis completed: "
        "findings=%d warnings=%d exit_code=%d",
        len(findings),
        len(warnings),
        process.returncode,
    )

    return AnalysisResult(
        findings=findings,
        warnings=list(dict.fromkeys(warnings)),
    )
