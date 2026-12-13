
from pathlib import Path
import re
from typing import Iterator

from src.issues.schemas import IssueInput, IssueLocalization
from src.models.repository import RepositoryWorkspace


MAX_RELEVANT_FILES = 5
MAX_RELEVANT_SYMBOLS = 10
MAX_KEYWORDS = 40
MAX_FILE_SIZE_BYTES = 1_000_000
MIN_FILE_SCORE = 8

SUPPORTED_EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx",
    ".java", ".go", ".rs", ".c", ".h",
    ".cpp", ".cc", ".cxx",
}

IGNORED_DIRECTORIES = {
    ".git", ".venv", "venv", "env",
    "__pycache__", "node_modules", ".idea",
    ".vscode", "dist", "build", "target",
    ".next", "coverage", "vendor",
}


def localize_issue(
    issue: IssueInput,
    workspace: RepositoryWorkspace,
) -> IssueLocalization:
    """Find repository files and symbols relevant to a supplied issue."""

    try:
        workspace_path = Path(workspace.workspace_path).resolve(strict=True)
    except (OSError, RuntimeError):
        raise ValueError("Repository workspace is unavailable.") from None

    if not workspace_path.is_dir():
        raise ValueError("Repository workspace is unavailable.")

    issue_text = f"{issue.title} {issue.description}"
    keywords = _extract_keywords(issue_text)

    if not keywords:
        return IssueLocalization(issue=issue)

    candidates: list[tuple[int, Path, list[str]]] = []

    for source_file in _iter_source_files(workspace_path):
        try:
            if source_file.stat().st_size > MAX_FILE_SIZE_BYTES:
                continue

            content = source_file.read_text(
                encoding="utf-8",
                errors="ignore",
            )
        except OSError:
            continue

        symbols = _extract_symbols(content)

        score = _calculate_file_score(
            source_file=source_file,
            workspace_path=workspace_path,
            content=content,
            symbols=symbols,
            keywords=keywords,
        )

        if score < MIN_FILE_SCORE:
            continue

        matching_symbols = _rank_symbols(symbols, keywords)

        candidates.append((score, source_file, matching_symbols))

    candidates.sort(
        key=lambda item: (-item[0], str(item[1]).lower())
    )

    selected = candidates[:MAX_RELEVANT_FILES]

    relevant_files = [
        path.relative_to(workspace_path).as_posix()
        for _, path, _ in selected
    ]

    relevant_symbols: list[str] = []

    for _, _, symbols in selected:
        relevant_symbols.extend(symbols)

    return IssueLocalization(
        issue=issue,
        relevant_files=relevant_files,
        relevant_symbols=_unique(relevant_symbols)[:MAX_RELEVANT_SYMBOLS],
    )


def _calculate_file_score(
    source_file: Path,
    workspace_path: Path,
    content: str,
    symbols: list[str],
    keywords: list[str],
) -> int:
    """Score a file using filename, path, symbol and content relevance."""

    score = 0
    filename = source_file.stem.lower()

    relative_path = source_file.relative_to(
        workspace_path
    ).as_posix().lower()

    path_parts = re.split(r"[/\\._-]+", relative_path)
    content_lower = content.lower()

    for keyword in keywords:
        if keyword == filename:
            score += 20
        elif keyword in filename:
            score += 12

        if keyword in path_parts:
            score += 6

        for symbol in symbols:
            symbol_lower = symbol.lower()

            if keyword == symbol_lower:
                score += 15
            elif keyword in symbol_lower:
                score += 8

        occurrences = len(
            re.findall(
                rf"\b{re.escape(keyword)}\b",
                content_lower,
            )
        )
        score += min(occurrences, 3)

    return score


def _extract_keywords(text: str) -> list[str]:
    """Extract meaningful technical keywords from issue text."""

    normalized = re.sub(r"[/\_.:-]+", " ", text.lower())

    words = re.findall(
        r"[a-zA-Z][a-zA-Z0-9]{2,}",
        normalized,
    )

    stop_words = {
        "the", "and", "for", "with", "this", "that",
        "from", "when", "then", "have", "has", "does",
        "not", "was", "were", "are", "can", "could",
        "should", "would", "will", "into", "user", "users",
        "issue", "error", "problem", "please", "unable",
        "working", "works", "function", "application",
        "system", "valid", "enter", "entered", "credentials",
    }

    return _unique(
        word for word in words if word not in stop_words
    )[:MAX_KEYWORDS]


def _extract_symbols(content: str) -> list[str]:
    """Extract common Python, JavaScript and TypeScript symbols."""

    patterns = [
        r"^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)",
        r"^\s*class\s+([A-Za-z_][A-Za-z0-9_]*)",
        r"^\s*(?:export\s+)?(?:default\s+)?function\s+"
        r"([A-Za-z_][A-Za-z0-9_]*)",
        r"^\s*(?:export\s+)?const\s+"
        r"([A-Za-z_][A-Za-z0-9_]*)\s*=",
    ]

    symbols: list[str] = []

    for pattern in patterns:
        symbols.extend(
            re.findall(pattern, content, re.MULTILINE)
        )

    return _unique(symbols)


def _rank_symbols(
    symbols: list[str],
    keywords: list[str],
) -> list[str]:
    """Rank extracted symbols by keyword relevance."""

    ranked: list[tuple[int, str]] = []

    for symbol in symbols:
        symbol_lower = symbol.lower()
        score = 0

        for keyword in keywords:
            if keyword == symbol_lower:
                score += 15
            elif keyword in symbol_lower:
                score += 8

        if score:
            ranked.append((score, symbol))

    ranked.sort(key=lambda item: (-item[0], item[1].lower()))

    return [symbol for _, symbol in ranked]


def _iter_source_files(
    workspace_path: Path,
) -> Iterator[Path]:
    """Yield supported source files without following symlinks."""

    for path in workspace_path.rglob("*"):
        relative_parts = path.relative_to(workspace_path).parts

        if any(
            part.lower() in IGNORED_DIRECTORIES
            for part in relative_parts[:-1]
        ):
            continue

        if path.is_symlink() or not path.is_file():
            continue

        if path.suffix.lower() not in SUPPORTED_EXTENSIONS:
            continue

        try:
            resolved = path.resolve(strict=True)
            resolved.relative_to(workspace_path)
        except (OSError, ValueError, RuntimeError):
            continue

        yield resolved


def _unique(values) -> list[str]:
    """Return unique values while preserving their original order."""

    return list(dict.fromkeys(values))
