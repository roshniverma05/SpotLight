
from pathlib import Path

from config.settings import settings


def resolve_managed_workspace(path: str | Path) -> Path:
    """Resolve an existing repository directory inside WORKSPACE_DIR."""
    root = Path(settings.WORKSPACE_DIR).resolve()
    candidate = Path(path).resolve(strict=True)

    try:
        candidate.relative_to(root)
    except ValueError:
        raise ValueError(
            "Repository workspace is outside the managed workspace directory."
        ) from None

    if candidate == root or not candidate.is_dir():
        raise ValueError("Invalid repository workspace directory.")

    return candidate
