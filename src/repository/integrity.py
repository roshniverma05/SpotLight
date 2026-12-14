import re
from pathlib import Path

from git import Repo
from git.exc import GitError

from src.repository.paths import resolve_managed_workspace


class WorkspaceIntegrityError(ValueError):
    """Raised when repository workspace integrity cannot be verified."""


def validate_workspace_integrity(
    path: str | Path,
    expected_commit_sha: str,
) -> Path:
    """
    Validate that a managed repository workspace matches its
    expected commit and contains no unauthorized file changes.
    """

    workspace = resolve_managed_workspace(path)

    if not re.fullmatch(
        r"[0-9a-fA-F]{40}",
        expected_commit_sha,
    ):
        raise WorkspaceIntegrityError(
            "Invalid expected commit SHA."
        )

    try:
        with Repo(
            workspace,
            search_parent_directories=False,
        ) as repo:

            if repo.bare or repo.working_tree_dir is None:
                raise WorkspaceIntegrityError(
                    "Workspace is not a valid Git working tree."
                )

            actual_root = Path(
                repo.working_tree_dir
            ).resolve()

            if actual_root != workspace:
                raise WorkspaceIntegrityError(
                    "Git working tree does not match managed workspace."
                )

            actual_commit_sha = repo.head.commit.hexsha

            if (
                actual_commit_sha.lower()
                != expected_commit_sha.lower()
            ):
                raise WorkspaceIntegrityError(
                    "Workspace commit does not match expected commit."
                )

            if repo.is_dirty(
                index=True,
                working_tree=True,
                untracked_files=True,
                submodules=True,
            ):
                raise WorkspaceIntegrityError(
                    "Workspace contains uncommitted changes."
                )

            ignored_files = repo.git.ls_files(
                "--others",
                "--ignored",
                "--exclude-standard",
                "-z",
            )

            if ignored_files:
                raise WorkspaceIntegrityError(
                    "Workspace contains ignored, untracked files. "
                    "Reacquire the repository."
                )

    except (GitError, OSError):
        raise WorkspaceIntegrityError(
            "Unable to verify repository workspace integrity."
        ) from None

    return workspace