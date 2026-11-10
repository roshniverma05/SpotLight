
"""Safe subprocess helpers shared by analysis and patching modules."""

import os
import shutil


class ToolNotFoundError(RuntimeError):
    """Raised when a required executable is unavailable."""


def minimal_env() -> dict[str, str]:
    """Build a minimal environment for subprocesses without passing API secrets."""
    allowed = (
        "PATH",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "TEMP",
        "TMP",
        "USERPROFILE",
        "HOME",
        "LANG",
        "LC_ALL",
    )

    env = {
        key: os.environ[key]
        for key in allowed
        if key in os.environ
    }

    # Windows subprocesses commonly require SystemRoot and TEMP.
    if os.name == "nt":
        for key in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP", "COMSPEC"):
            if key in os.environ:
                env[key] = os.environ[key]

    return env


def tool_path(name: str) -> str:
    """Return the absolute path of an installed executable."""
    if not name or name.strip() != name:
        raise ValueError("Executable name must be a non-empty string.")

    resolved = shutil.which(name)

    if resolved is None:
        raise ToolNotFoundError(
            f"Required executable '{name}' was not found on PATH."
        )

    return resolved
