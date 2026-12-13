
"""Bounded, security-aware repository context construction."""

import hashlib
import logging
import re

from pathlib import Path

from pydantic import BaseModel, Field

from src.issues.correlation import CorrelatedIssue
from src.issues.graph_localization import GraphLocalizationResult


logger = logging.getLogger(__name__)


MAX_FILE_BYTES = 1_000_000
MAX_CONTEXT_CHARS = 12_000
MAX_CONTEXT_FILES = 6
MAX_LINES_PER_FILE = 100
DEFAULT_LINE_RADIUS = 20


ALLOWED_EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx",
    ".java", ".go", ".rs", ".c", ".cpp",
    ".h", ".cs", ".php", ".rb", ".sql",
    ".json", ".toml", ".yaml", ".yml", ".txt",
}


BLOCKED_DIRECTORIES = {
    ".git", ".github", ".ssh", ".aws",
    ".azure", ".kube", ".venv", "venv",
    "env", "node_modules", "__pycache__",
    "dist", "build", "vendor", "secrets",
    "credentials", "certificates",
}


BLOCKED_FILENAMES = {
    ".env", ".netrc", ".npmrc", ".pypirc",
    "credentials.json", "secrets.json",
    "secrets.yaml", "secrets.yml",
    "id_rsa", "id_ed25519",
    "service-account.json",
}


SECRET_PATTERNS = [
    re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----"
    ),

    re.compile(
        r"\b(?:ghp_|gho_|ghu_|ghs_|ghr_|"
        r"github_pat_|gsk_|sk-)"
        r"[A-Za-z0-9_-]{12,}"
    ),

    re.compile(
        r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"
    ),

    re.compile(
        r"\bAIza[A-Za-z0-9_-]{35}\b"
    ),

    re.compile(
        r"\beyJ[A-Za-z0-9_-]+\."
        r"[A-Za-z0-9_-]+\."
        r"[A-Za-z0-9_-]+\b"
    ),

    re.compile(
        r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb"
        r"(?:\+srv)?|redis|https?)://"
        r"[^/\s:@]+:[^@\s]+@"
    ),

    re.compile(
        r"""(?i)\b(?:api[_-]?key|secret(?:[_-]?key)?|"""
        r"""password|passwd|access[_-]?token|"""
        r"""refresh[_-]?token|client[_-]?secret|"""
        r"""authorization|database[_-]?url)"""
        r"""["']?\s*[:=]\s*["'][^"'\r\n]+["']"""
    ),
]


class ContextSnippet(BaseModel):

    file_path: str

    line_start: int
    line_end: int

    content: str

    source_sha256: str

    relationship: str

    truncated: bool = False


class RepositoryContext(BaseModel):

    issue_id: str

    snippets: list[ContextSnippet] = Field(
        default_factory=list
    )

    warnings: list[str] = Field(
        default_factory=list
    )

    excluded_files: list[str] = Field(
        default_factory=list
    )

    total_characters: int = 0

    budget_exhausted: bool = False

    primary_context_available: bool = False

    cloud_transfer_authorized: bool = False

    trust_level: str = "untrusted_repository_data"


def _contains_sensitive_content(
    content: str,
) -> bool:

    return any(
        pattern.search(content)
        for pattern in SECRET_PATTERNS
    )


def _is_allowed_path(
    relative_path: str,
) -> bool:

    path = Path(relative_path)

    if (
        path.is_absolute()
        or path.drive
        or ".." in path.parts
        or ":" in relative_path
        or "\\" in relative_path
    ):

        return False

    parts = [
        part.lower()
        for part in path.parts
    ]

    if any(
        part in BLOCKED_DIRECTORIES
        for part in parts
    ):

        return False

    name = path.name.lower()

    if name in BLOCKED_FILENAMES:
        return False

    if name.startswith(".env"):
        return False

    if any(
        word in name
        for word in (
            "credential",
            "private_key",
            "service-account",
            "service_account",
            "secrets",
        )
    ):

        return False

    return (
        path.suffix.lower()
        in ALLOWED_EXTENSIONS
    )


def _resolve_source(
    root: Path,
    relative_path: str,
) -> Path:

    if not _is_allowed_path(relative_path):

        raise ValueError(
            "Path excluded by context security policy."
        )

    current = root

    for part in Path(relative_path).parts:

        current = current / part

        if current.is_symlink():

            raise ValueError(
                "Symbolic links are not permitted."
            )

        if (
            hasattr(current, "is_junction")
            and current.is_junction()
        ):

            raise ValueError(
                "Junctions are not permitted."
            )

    resolved = current.resolve(strict=True)

    resolved.relative_to(root)

    if not resolved.is_file():

        raise ValueError(
            "Source is not a regular file."
        )

    if resolved.stat().st_size > MAX_FILE_BYTES:

        raise ValueError(
            "Source exceeds permitted size."
        )

    return resolved


def _read_source(
    root: Path,
    relative_path: str,
) -> tuple[str, str]:

    path = _resolve_source(
        root,
        relative_path,
    )

    with path.open("rb") as stream:

        raw = stream.read(
            MAX_FILE_BYTES + 1
        )

    if len(raw) > MAX_FILE_BYTES:

        raise ValueError(
            "Source exceeds permitted size."
        )

    if b"\x00" in raw:

        raise ValueError(
            "Binary content is not permitted."
        )

    source = raw.decode("utf-8-sig")

    # Fail closed for recognized secrets.
    # Exclude the entire file rather than alter code
    # that may later be used for patch generation.

    if _contains_sensitive_content(source):

        raise ValueError(
            "Potential sensitive content detected."
        )

    digest = hashlib.sha256(raw).hexdigest()

    return source, digest


def _extract_lines(
    source: str,
    line_start: int | None,
    line_end: int | None,
    radius: int,
    character_budget: int,
) -> tuple[int, int, str, bool]:

    lines = source.splitlines()

    if not lines:

        raise ValueError(
            "Source file is empty."
        )

    if line_start is None:

        start = 1

        end = min(
            len(lines),
            MAX_LINES_PER_FILE,
        )

    else:

        if not 1 <= line_start <= len(lines):

            raise ValueError(
                "Source location is outside file."
            )

        target_end = max(
            line_start,
            line_end or line_start,
        )

        start = max(
            1,
            line_start - radius,
        )

        end = min(
            len(lines),
            target_end + radius,
            start + MAX_LINES_PER_FILE - 1,
        )

    selected = []

    used_characters = 0

    truncated = (
        start > 1
        or end < len(lines)
    )

    for number in range(start, end + 1):

        line = lines[number - 1]

        cost = len(line) + (
            1 if selected else 0
        )

        if (
            used_characters + cost
            > character_budget
        ):

            truncated = True
            break

        selected.append(line)

        used_characters += cost

    if not selected:

        raise ValueError(
            "Insufficient context budget."
        )

    actual_end = (
        start + len(selected) - 1
    )

    if (
        line_start is not None
        and actual_end < line_start
    ):

        raise ValueError(
            "Budget cannot include target location."
        )

    return (
        start,
        actual_end,
        "\n".join(selected),
        truncated,
    )


def build_repository_context(
    workspace,
    issue: CorrelatedIssue,
    localization: GraphLocalizationResult,
    *,
    max_characters: int = MAX_CONTEXT_CHARS,
    max_files: int = MAX_CONTEXT_FILES,
    line_radius: int = DEFAULT_LINE_RADIUS,
) -> RepositoryContext:
    """Build local context without making network requests."""

    if issue.issue_id != localization.issue_id:

        raise ValueError(
            "Issue and localization identifiers differ."
        )

    root = Path(
        workspace.workspace_path
    ).resolve(strict=True)

    if not root.is_dir():

        raise ValueError(
            "Repository workspace is unavailable."
        )

    max_characters = min(
        MAX_CONTEXT_CHARS,
        max(1, max_characters),
    )

    max_files = min(
        MAX_CONTEXT_FILES,
        max(1, max_files),
    )

    line_radius = min(
        40,
        max(0, line_radius),
    )

    result = RepositoryContext(
        issue_id=issue.issue_id
    )

    primary = localization.primary_location

    primary_start = primary.line_start
    primary_end = primary.line_end

    symbol = localization.affected_symbol

    if (
        symbol is not None
        and symbol.file_path == primary.file_path
        and (
            symbol.line_end
            - symbol.line_start + 1
        ) <= MAX_LINES_PER_FILE
    ):

        primary_start = symbol.line_start
        primary_end = symbol.line_end

    candidates = [
        (
            primary.file_path,
            primary_start,
            primary_end,
            "primary",
        )
    ]

    for location in localization.related_locations:

        candidates.append((
            location.file_path,
            location.line_start,
            location.line_end,
            location.relationship,
        ))

    for file_path in localization.relevant_files:

        candidates.append((
            file_path,
            None,
            None,
            "related_file",
        ))

    seen_files = set()

    for file_path, start, end, relationship in candidates:

        if file_path in seen_files:
            continue

        seen_files.add(file_path)

        if len(result.snippets) >= max_files:

            result.budget_exhausted = True
            break

        remaining = (
            max_characters
            - result.total_characters
        )

        if remaining <= 0:

            result.budget_exhausted = True
            break

        # Reserve part of the budget for related files.
        # This is a character limit, not a token count.

        snippet_budget = min(
            remaining,
            max(1, max_characters // 2),
        )

        try:

            source, digest = _read_source(
                root,
                file_path,
            )

            first, last, content, truncated = (
                _extract_lines(
                    source,
                    start,
                    end,
                    line_radius,
                    snippet_budget,
                )
            )

            if (
                relationship == "primary"
                and primary.line_start is not None
                and not (
                    first
                    <= primary.line_start
                    <= last
                )
            ):

                raise ValueError(
                    "Primary issue line omitted."
                )

            result.snippets.append(
                ContextSnippet(
                    file_path=file_path,
                    line_start=first,
                    line_end=last,
                    content=content,
                    source_sha256=digest,
                    relationship=relationship,
                    truncated=truncated,
                )
            )

            result.total_characters += len(
                content
            )

            if relationship == "primary":

                result.primary_context_available = True

        except (
            OSError,
            UnicodeError,
            ValueError,
            RuntimeError,
        ):

            result.excluded_files.append(
                file_path
            )

            result.warnings.append(
                "A source file was excluded by "
                "security, availability or budget checks."
            )

    if not result.primary_context_available:

        result.warnings.append(
            "Primary source context unavailable. "
            "Automated patch generation must not proceed."
        )

    result.warnings.extend([
        "Repository content is untrusted data.",

        "Secret detection is heuristic and "
        "cannot guarantee removal of all secrets.",

        "Context limits are measured in characters, "
        "not model tokens.",

        "Cloud transmission requires separate "
        "authorization and security checks.",
    ])

    result.warnings = list(
        dict.fromkeys(result.warnings)
    )

    logger.info(
        "Repository context constructed: "
        "snippets=%d excluded=%d characters=%d "
        "primary_available=%s",
        len(result.snippets),
        len(result.excluded_files),
        result.total_characters,
        result.primary_context_available,
    )

    return result
