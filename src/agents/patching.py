
"""Create isolated candidate copies, validate patches, and persist run metadata."""

import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from config.settings import settings
from src.analysis.process import minimal_env, tool_path
from src.models.repository import RepositoryWorkspace


IGNORED_NAMES = {
    ".git", ".venv", "venv", "env", "node_modules",
    "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
    "dist", "build", "target", ".next", "coverage",
    ".idea", ".vscode",
}

SECRET_NAMES = {
    ".env", ".npmrc", ".pypirc", ".netrc",
    "id_rsa", "id_ed25519",
}

SECRET_SUFFIXES = (".pem", ".key", ".p12", ".pfx")
MAX_PATCH_BYTES = 100_000
MAX_CHANGED_FILES = 30


def _is_ignored_name(name: str) -> bool:
    ignored = {item.lower() for item in IGNORED_NAMES}
    return name.lower() in ignored


def _is_secret_name(name: str) -> bool:
    lowered = name.lower()
    return (
        lowered in SECRET_NAMES
        or lowered.startswith(".env.")
        or lowered.endswith(SECRET_SUFFIXES)
    )


def _copy_ignore(_directory: str, names: list[str]) -> set[str]:
    """Exclude generated folders and likely secret-bearing files."""
    return {
        name
        for name in names
        if _is_ignored_name(name) or _is_secret_name(name)
    }


def _validate_patch_paths(patch: str) -> None:
    """Validate a unified diff before Git is allowed to apply it."""
    if not patch.strip() or "diff --git " not in patch or "+++ " not in patch:
        raise ValueError("The model did not return a valid unified Git diff.")

    if len(patch.encode("utf-8")) > MAX_PATCH_BYTES:
        raise ValueError("Patch exceeds the 100 KB size limit.")

    if "GIT binary patch" in patch or "Binary files " in patch:
        raise ValueError("Binary patches are not accepted.")

    if re.search(
        r"^(?:new file mode|old mode|new mode) 120000$",
        patch,
        flags=re.MULTILINE,
    ):
        raise ValueError("Symlink changes are not accepted.")

    changed_paths: set[str] = set()

    for line in patch.splitlines():
        if not (line.startswith("+++ ") or line.startswith("--- ")):
            continue

        raw = line[4:].split("\t", 1)[0].strip()

        if raw == "/dev/null":
            continue

        raw = raw.replace("\\", "/")

        if raw.startswith(("a/", "b/")):
            raw = raw[2:]

        # Reject POSIX, UNC, drive-rooted, and traversal paths.
        if (
            not raw
            or raw.startswith("/")
            or re.match(r"^[A-Za-z]:", raw)
        ):
            raise ValueError("Patch contains an unsafe file path.")

        parts = raw.split("/")

        if any(part in ("", ".", "..") for part in parts):
            raise ValueError("Patch contains an unsafe file path.")

        lowered_parts = [part.lower() for part in parts]

        if ".git" in lowered_parts:
            raise ValueError("Patch may not modify Git metadata.")

        if any(_is_secret_name(part) for part in parts):
            raise ValueError("Patch may not modify secret-bearing files.")

        changed_paths.add("/".join(parts))

    if len(changed_paths) > MAX_CHANGED_FILES:
        raise ValueError("Patch changes more than 30 files.")


def validate_patch(patch: str) -> None:
    """Public compatibility wrapper for patch validation."""
    _validate_patch_paths(patch)


def _reject_existing_symlinks(root: Path) -> None:
    """Reject symlinks in content that would be copied into a candidate."""
    root = root.resolve()

    for current, dirnames, filenames in os.walk(
        root,
        topdown=True,
        followlinks=False,
    ):
        current_path = Path(current)
        safe_directories: list[str] = []

        for name in dirnames:
            if _is_ignored_name(name) or _is_secret_name(name):
                continue

            path = current_path / name

            if path.is_symlink():
                raise ValueError(
                    "Repository contains an unsupported symbolic link: "
                    f"{path.relative_to(root).as_posix()}"
                )

            safe_directories.append(name)

        dirnames[:] = safe_directories

        for name in filenames:
            if _is_ignored_name(name) or _is_secret_name(name):
                continue

            path = current_path / name

            if path.is_symlink():
                raise ValueError(
                    "Repository contains an unsupported symbolic link: "
                    f"{path.relative_to(root).as_posix()}"
                )


def create_candidate_and_apply_patch(
    workspace: RepositoryWorkspace,
    run_id: str,
    attempt: int,
    patch: str,
) -> Path:
    """Copy the repository into a managed candidate and apply a validated diff."""
    _validate_patch_paths(patch)

    if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", run_id):
        raise ValueError("Invalid agent run ID.")

    if attempt < 1:
        raise ValueError("Attempt number must be at least 1.")

    source = Path(workspace.workspace_path).resolve()

    if not source.is_dir():
        raise FileNotFoundError("The acquired repository workspace is unavailable.")

    _reject_existing_symlinks(source)

    managed_root = Path(settings.WORKSPACE_DIR).resolve() / "agent_candidates"
    managed_root.mkdir(parents=True, exist_ok=True)

    candidates_root = (managed_root / run_id).resolve()

    if managed_root.resolve() not in candidates_root.parents:
        raise ValueError("Candidate directory escaped its managed root.")

    candidates_root.mkdir(parents=True, exist_ok=True)

    candidate = (candidates_root / f"attempt-{attempt}").resolve()

    if candidates_root not in candidate.parents:
        raise ValueError("Candidate path escaped its managed directory.")

    if candidate.exists() or candidate.is_symlink():
        if candidate.is_symlink() or not candidate.is_dir():
            raise ValueError("Candidate path is not a safe directory.")
        shutil.rmtree(candidate)

    shutil.copytree(
        source,
        candidate,
        symlinks=False,
        ignore=_copy_ignore,
    )

    _reject_existing_symlinks(candidate)

    env = minimal_env()
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_CONFIG_NOSYSTEM"] = "1"

    git = tool_path("git")

    initialized = subprocess.run(
        [git, "init", "--quiet"],
        cwd=candidate,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )

    if initialized.returncode != 0:
        raise RuntimeError("Could not initialize the candidate workspace.")

    checked = subprocess.run(
        [
            git, "apply", "--check",
            "--whitespace=nowarn", "-",
        ],
        cwd=candidate,
        env=env,
        input=patch,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )

    if checked.returncode != 0:
        detail = (checked.stderr or checked.stdout or "Patch check failed.").strip()
        raise ValueError(f"Patch does not apply cleanly: {detail[:1200]}")

    applied = subprocess.run(
        [
            git, "apply",
            "--whitespace=nowarn", "-",
        ],
        cwd=candidate,
        env=env,
        input=patch,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )

    if applied.returncode != 0:
        detail = (
            applied.stderr or applied.stdout or "Patch application failed."
        ).strip()
        raise ValueError(f"Could not apply patch: {detail[:1200]}")

    _reject_existing_symlinks(candidate)

    return candidate


def persist_run_manifest(state: dict[str, Any]) -> None:
    """Atomically persist run metadata needed for later review and approval."""
    run_id = state.get("run_id")

    if not run_id or not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", str(run_id)):
        return

    managed_root = Path(settings.WORKSPACE_DIR).resolve() / "agent_candidates"
    run_root = (managed_root / str(run_id)).resolve()

    if managed_root.resolve() not in run_root.parents:
        return

    run_root.mkdir(parents=True, exist_ok=True)

    workspace = state.get("workspace")
    issue = state.get("selected_issue")
    localization = state.get("localization")

    manifest = {
        "run_id": str(run_id),
        "user_id": str(state.get("user_id")) if state.get("user_id") is not None else None,
        "repository": (
            workspace.repository.model_dump(mode="json")
            if workspace is not None else None
        ),
        "workspace_id": (
            str(workspace.workspace_id) if workspace is not None else None
        ),
        "source_commit": (
            workspace.commit_sha if workspace is not None else None
        ),
        "issue": issue.model_dump(mode="json") if issue is not None else None,
        "localization": (
            localization.model_dump(mode="json")
            if localization is not None else None
        ),
        "diagnosis": state.get("diagnosis"),
        "patch": state.get("patch"),
        "candidate_path": state.get("candidate_path"),
        "verification": state.get("verification"),
        "retry_count": int(state.get("retry_count", 0)),
        "status": state.get("status"),
        "warnings": list(state.get("warnings", [])),
    }

    fd, temporary_name = tempfile.mkstemp(
        prefix="run-",
        suffix=".tmp",
        dir=run_root,
    )

    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(manifest, handle, indent=2, ensure_ascii=False)

        os.replace(temporary_name, run_root / "run.json")
    finally:
        if os.path.exists(temporary_name):
            os.unlink(temporary_name)
