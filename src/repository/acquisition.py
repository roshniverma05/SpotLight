import base64
import hashlib
import logging
import os
import shutil
from pathlib import Path
from uuid import UUID, uuid4

from git import Repo
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from config.settings import settings
from src.github.repositories import (
    get_github_repository,
    get_github_repository_current_commit,
)
from src.models.repository import RepositoryRef, RepositoryWorkspace
from src.models.repository_record import RepositoryRecord
from src.models.repository_version import RepositoryVersion
from src.repository.paths import resolve_managed_workspace
from src.repository.integrity import validate_workspace_integrity


logger = logging.getLogger(__name__)


def _lock_repository_acquisition(
    db: Session,
    user_id: UUID,
    repository: RepositoryRef,
) -> None:
    """Serialize acquisition for the same user and repository."""

    identity = (
        f"{user_id}:{repository.provider}:"
        f"{repository.owner.lower()}:"
        f"{repository.repository.lower()}"
    )

    lock_key = int.from_bytes(
        hashlib.sha256(identity.encode("utf-8")).digest()[:8],
        byteorder="big",
        signed=True,
    )

    db.execute(
        text("SELECT pg_advisory_xact_lock(:lock_key)"),
        {"lock_key": lock_key},
    )


def _find_repository_record(
    db: Session,
    user_id: UUID,
    repository: RepositoryRef,
) -> RepositoryRecord | None:

    statement = select(RepositoryRecord).where(
        RepositoryRecord.user_id == user_id,
        RepositoryRecord.provider == repository.provider,
        RepositoryRecord.owner == repository.owner,
        RepositoryRecord.repository == repository.repository,
    )

    return db.scalar(statement)


def _create_repository_record(
    db: Session,
    user_id: UUID,
    repository: RepositoryRef,
) -> RepositoryRecord:

    record = RepositoryRecord(
        user_id=user_id,
        provider=repository.provider,
        owner=repository.owner,
        repository=repository.repository,
    )

    db.add(record)
    db.flush()

    return record


def _find_repository_version(
    db: Session,
    repository_id: UUID,
    commit_sha: str,
) -> RepositoryVersion | None:

    statement = select(RepositoryVersion).where(
        RepositoryVersion.repository_id == repository_id,
        RepositoryVersion.commit_sha == commit_sha,
    )

    return db.scalar(statement)


def _existing_managed_workspace(
    version: RepositoryVersion,
) -> Path | None:

    try:
        return validate_workspace_integrity(
            version.workspace_path,
            version.commit_sha,
        )

    except (OSError, RuntimeError, ValueError):
        return None


def _clone_repository(
    repository: RepositoryRef,
    access_token: str,
) -> tuple[UUID, Path, str]:
    """Clone without embedding credentials in the remote URL."""

    workspace_id = uuid4()

    workspace_path = (
        settings.WORKSPACE_DIR / f"repo_{workspace_id.hex}"
    )

    workspace_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    clone_url = (
        f"https://github.com/{repository.owner}/"
        f"{repository.repository}.git"
    )

    encoded_credentials = base64.b64encode(
        f"x-access-token:{access_token}".encode("utf-8")
    ).decode("ascii")

    git_env = os.environ.copy()

    git_env["GIT_CONFIG_COUNT"] = "1"
    git_env["GIT_CONFIG_KEY_0"] = "http.extraheader"
    git_env["GIT_CONFIG_VALUE_0"] = (
        f"Authorization: Basic {encoded_credentials}"
    )
    git_env["GIT_TERMINAL_PROMPT"] = "0"

    try:
        with Repo.clone_from(
            clone_url,
            workspace_path,
            env=git_env,
        ) as repo:

            commit_sha = repo.head.commit.hexsha

        managed_path = validate_workspace_integrity(
            workspace_path,
            commit_sha,
        )

        return workspace_id, managed_path, commit_sha

    except Exception:
        shutil.rmtree(
            workspace_path,
            ignore_errors=True,
        )

        raise RuntimeError(
            "Repository clone failed. Check sanitized server logs."
        ) from None


def acquire_or_reuse_repository(
    db: Session,
    user_id: UUID,
    repository: RepositoryRef,
    access_token: str,
) -> RepositoryWorkspace:
    """
    Acquire or reuse an integrity-validated GitHub workspace.

    Acquisition is serialized using a PostgreSQL transaction-level
    advisory lock. Workspace validation and response construction
    occur before committing database changes.
    """

    if repository.provider != "github":
        raise ValueError(
            "Repository acquisition currently supports GitHub only."
        )

    workspace_path: Path | None = None
    commit_started = False

    try:
        _lock_repository_acquisition(
            db=db,
            user_id=user_id,
            repository=repository,
        )

        github_repository = get_github_repository(
            access_token=access_token,
            owner=repository.owner,
            repository=repository.repository,
        )

        default_branch = github_repository.get("default_branch")

        if not default_branch:
            raise RuntimeError(
                "GitHub repository does not have a default branch."
            )

        current_commit_sha = get_github_repository_current_commit(
            access_token=access_token,
            owner=repository.owner,
            repository=repository.repository,
            default_branch=default_branch,
        )

        repository_record = _find_repository_record(
            db=db,
            user_id=user_id,
            repository=repository,
        )

        if repository_record is None:
            repository_record = _create_repository_record(
                db=db,
                user_id=user_id,
                repository=repository,
            )

        existing_version = _find_repository_version(
            db=db,
            repository_id=repository_record.id,
            commit_sha=current_commit_sha,
        )

        # Reuse an existing workspace only if its integrity is valid.
        if existing_version is not None:

            existing_path = _existing_managed_workspace(
                existing_version
            )

            if existing_path is not None:

                result = RepositoryWorkspace(
                    workspace_id=existing_version.workspace_id,
                    repository=repository,
                    workspace_path=existing_path,
                    commit_sha=existing_version.commit_sha,
                )

                # End the transaction and release the advisory lock.
                db.commit()

                return result

        # No valid existing workspace: acquire a fresh clone.
        (
            workspace_id,
            workspace_path,
            acquired_commit_sha,
        ) = _clone_repository(
            repository=repository,
            access_token=access_token,
        )

        # Reject acquisition if the remote changed during cloning.
        if acquired_commit_sha != current_commit_sha:
            raise RuntimeError(
                "Repository changed during acquisition. "
                "Please retry the acquisition."
            )

        # Replace an invalid workspace or register a new version.
        if existing_version is not None:

            existing_version.workspace_id = workspace_id
            existing_version.workspace_path = str(workspace_path)

        else:
            version = RepositoryVersion(
                repository_id=repository_record.id,
                commit_sha=acquired_commit_sha,
                workspace_id=workspace_id,
                workspace_path=str(workspace_path),
            )

            db.add(version)

        # Detect database constraint violations before committing.
        db.flush()

        # Validate and construct the response before committing.
        result = RepositoryWorkspace(
            workspace_id=workspace_id,
            repository=repository,
            workspace_path=validate_workspace_integrity(
                workspace_path,
                acquired_commit_sha,
            ),
            commit_sha=acquired_commit_sha,
        )

        # Once commit begins, its outcome may be uncertain if
        # the database connection fails.
        commit_started = True

        db.commit()

        return result

    except Exception:

        try:
            db.rollback()

        finally:

            if workspace_path is not None:

                if not commit_started:

                    shutil.rmtree(
                        workspace_path,
                        ignore_errors=True,
                    )

                else:
                    # Retain the workspace because PostgreSQL may
                    # already have committed its database record.
                    logger.warning(
                        "Acquisition commit outcome uncertain; "
                        "workspace retained for reconciliation."
                    )

        raise