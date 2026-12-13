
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
from src.repository.paths import resolve_managed_workspace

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
    """Apply a validated patch to an isolated managed candidate."""

    import hashlib

    _validate_patch_paths(patch)

    if not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", run_id):
        raise ValueError("Invalid agent run ID.")

    if attempt < 1:
        raise ValueError("Attempt number must be at least 1.")

    source = resolve_managed_workspace(
        workspace.workspace_path
    )

    _reject_existing_symlinks(source)

    workspace_root = Path(
        settings.WORKSPACE_DIR
    ).resolve()

    managed_root = workspace_root / "agent_candidates"

    if managed_root.is_symlink():
        raise ValueError("Unsafe candidate root.")

    if getattr(managed_root, "is_junction", lambda: False)():
        raise ValueError("Unsafe candidate root junction.")

    managed_root.mkdir(
        parents=True,
        exist_ok=True,
    )

    managed_root = managed_root.resolve()

    if (
        source == workspace_root
        or source == managed_root
        or source in managed_root.parents
        or managed_root in source.parents
    ):
        raise ValueError(
            "Invalid source workspace for candidate creation."
        )

    candidates_root = managed_root / run_id

    if (
        candidates_root.is_symlink()
        or getattr(
            candidates_root,
            "is_junction",
            lambda: False,
        )()
    ):
        raise ValueError("Unsafe candidate run directory.")

    candidates_root = candidates_root.resolve()

    if managed_root not in candidates_root.parents:
        raise ValueError(
            "Candidate directory escaped its managed root."
        )

    candidates_root.mkdir(
        parents=True,
        exist_ok=True,
    )

    candidate = candidates_root / f"attempt-{attempt}"

    if (
        candidate.is_symlink()
        or getattr(
            candidate,
            "is_junction",
            lambda: False,
        )()
    ):
        raise ValueError("Unsafe candidate path.")

    candidate = candidate.resolve()

    if candidates_root not in candidate.parents:
        raise ValueError(
            "Candidate path escaped its managed directory."
        )

    if candidate.exists():
        if not candidate.is_dir():
            raise ValueError(
                "Candidate path is not a safe directory."
            )

        shutil.rmtree(candidate)

    def snapshot(root: Path) -> dict[str, str]:
        """Fingerprint copied repository content."""

        hashes = {}

        for current, directories, filenames in os.walk(
            root,
            topdown=True,
            followlinks=False,
        ):

            current_path = Path(current)

            ignored = _copy_ignore(
                str(current_path),
                directories + filenames,
            )

            directories[:] = [
                name
                for name in directories
                if name not in ignored
            ]

            for name in directories:

                directory = current_path / name

                if (
                    directory.is_symlink()
                    or getattr(
                        directory,
                        "is_junction",
                        lambda: False,
                    )()
                ):
                    raise ValueError(
                        "Unsafe directory in repository."
                    )

            for name in filenames:

                if name in ignored:
                    continue

                file = current_path / name

                if file.is_symlink() or not file.is_file():
                    raise ValueError(
                        "Unsafe file in repository."
                    )

                digest = hashlib.sha256()

                with file.open("rb") as stream:

                    for chunk in iter(
                        lambda: stream.read(65536),
                        b"",
                    ):
                        digest.update(chunk)

                hashes[
                    file.relative_to(root).as_posix()
                ] = digest.hexdigest()

        return hashes

    original_hashes = snapshot(source)

    expected_changes = {}

    current_file = None

    for line in patch.split("\n"):

        if line.startswith("diff --git "):

            match = re.fullmatch(
                r"diff --git a/([A-Za-z0-9_./-]+) b/([A-Za-z0-9_./-]+)",
                line,
            )

            if not match or match.group(1) != match.group(2):

                raise ValueError(
                    "Unsupported patch file header."
                )

            current_file = match.group(1)

            if current_file in expected_changes:

                raise ValueError(
                    "Duplicate patch file section."
                )

            expected_changes[current_file] = None

        elif line.startswith("index "):

            match = re.fullmatch(
                r"index ([0-9a-f]{64})\.\.([0-9a-f]{64})",
                line,
            )

            if match and current_file is not None:

                if expected_changes[current_file] is not None:

                    raise ValueError(
                        "Duplicate patch fingerprint."
                    )

                expected_changes[current_file] = (
                    match.group(1),
                    match.group(2),
                )

    fingerprinted = any(
        value is not None
        for value in expected_changes.values()
    )

    if fingerprinted:

        if any(
            value is None
            for value in expected_changes.values()
        ):

            raise ValueError(
                "Incomplete patch fingerprints."
            )

        for name, hashes in expected_changes.items():

            before_hash, after_hash = hashes

            if original_hashes.get(name) != before_hash:

                raise ValueError(
                    "Patch original fingerprint mismatch."
                )

            if before_hash == after_hash:

                raise ValueError(
                    "Patch fingerprints indicate no change."
                )

        # These fingerprints represent raw file bytes,
        # not Git blob object identifiers.
        # Remove them before invoking Git apply.

        patch = re.sub(
            r"(?m)^index [0-9a-f]{64}\.\.[0-9a-f]{64}\n",
            "",
            patch,
        )

    # Binary transmission prevents Windows subprocess
    # text mode from converting LF patch lines to CRLF.

    patch_bytes = patch.encode("utf-8")

    env = minimal_env()

    # Remove inherited Git repository overrides.

    for key in list(env):
        if key.upper().startswith("GIT_"):
            env.pop(key, None)

    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_ATTR_NOSYSTEM"] = "1"

    git = tool_path("git")

    git_prefix = [
        git,
        "-c", "core.autocrlf=false",
        "-c", "core.eol=lf",
        "-c", "core.safecrlf=false",
        "-c", "core.attributesFile=" + os.devnull,
    ]

    def run_git(arguments, data=None):

        return subprocess.run(
            git_prefix + arguments,
            cwd=candidate,
            env=env,
            input=data,
            capture_output=True,
            timeout=30,
            check=False,
        )

    def output(result):

        return (
            result.stderr + result.stdout
        ).decode(
            "utf-8",
            errors="replace",
        ).strip()

    try:

        shutil.copytree(
            source,
            candidate,
            symlinks=False,
            ignore=_copy_ignore,
        )

        _reject_existing_symlinks(candidate)

        before_hashes = snapshot(candidate)

        if before_hashes != original_hashes:
            raise ValueError(
                "Candidate copy does not match original source."
            )

        initialized = run_git([
            "init",
            "--quiet",
            "--template=",
        ])

        if initialized.returncode != 0:
            raise RuntimeError(
                "Could not initialize candidate workspace."
            )

        boundary = run_git([
            "rev-parse",
            "--show-toplevel",
        ])

        if boundary.returncode != 0:
            raise RuntimeError(
                "Could not verify candidate Git boundary."
            )

        actual_root = Path(
            boundary.stdout.decode("utf-8").strip()
        ).resolve()

        if actual_root != candidate:
            raise ValueError(
                "Git repository boundary mismatch."
            )

        checked = run_git(
            [
                "apply",
                "--verbose",
                "--check",
                "--whitespace=nowarn",
                "-",
            ],
            patch_bytes,
        )

        check_detail = output(checked)

        if (
            checked.returncode != 0
            or "skipped patch" in check_detail.lower()
        ):
            raise ValueError(
                "Patch does not apply cleanly: "
                + check_detail[:1200]
            )

        applied = run_git(
            [
                "apply",
                "--verbose",
                "--whitespace=nowarn",
                "-",
            ],
            patch_bytes,
        )

        apply_detail = output(applied)

        if (
            applied.returncode != 0
            or "skipped patch" in apply_detail.lower()
        ):
            raise ValueError(
                "Could not apply patch: "
                + apply_detail[:1200]
            )

        _reject_existing_symlinks(candidate)

        after_hashes = snapshot(candidate)

        changed_files = {
            name
            for name in (
                before_hashes.keys()
                | after_hashes.keys()
            )
            if before_hashes.get(name)
            != after_hashes.get(name)
        }

        if not changed_files:
            raise ValueError(
                "Patch reported success without changing source."
            )

        if expected_changes:

            if changed_files != set(expected_changes):

                raise ValueError(
                    "Unexpected candidate file modifications."
                )

        if fingerprinted:

            for name, hashes in expected_changes.items():

                before_hash, after_hash = hashes

                if after_hashes.get(name) != after_hash:

                    raise ValueError(
                        "Candidate resulting fingerprint mismatch."
                    )

        # Confirm the applied diff can be reversed.

        reverse_check = run_git(
            [
                "apply",
                "--reverse",
                "--check",
                "--whitespace=nowarn",
                "-",
            ],
            patch_bytes,
        )

        if reverse_check.returncode != 0:
            raise ValueError(
                "Applied patch failed reverse validation."
            )

        # Confirm original repository was not modified.

        if snapshot(source) != original_hashes:
            raise ValueError(
                "Original repository integrity check failed."
            )

        return candidate

    except Exception:

        # Never return a partially repaired candidate.

        if candidate.is_dir() and not candidate.is_symlink():
            shutil.rmtree(candidate)

        raise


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
