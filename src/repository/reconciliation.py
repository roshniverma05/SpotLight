import re
import stat
import time
from pathlib import Path
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from config.settings import settings
from src.models.repository_version import RepositoryVersion


WORKSPACE_PATTERN = re.compile(
    r"repo_([0-9a-f]{32})"
)

MIN_ORPHAN_AGE_SECONDS = 86400
MAX_WORKSPACE_ENTRIES = 100000


def identify_orphaned_workspaces(
    db: Session,
) -> list[Path]:
    """
    Identify potentially orphaned repository workspaces.

    This operation is read-only. Unregistered workspaces
    are never automatically deleted.
    """

    root = Path(
        settings.WORKSPACE_DIR
    ).resolve()

    if not root.is_dir():
        return []

    statement = select(
        RepositoryVersion.workspace_id,
        RepositoryVersion.workspace_path,
    )

    registered_ids = set()
    registered_paths = set()

    for workspace_id, workspace_path in db.execute(
        statement
    ):
        registered_ids.add(workspace_id)

        registered_paths.add(
            Path(workspace_path).resolve()
        )

    candidates = []
    current_time = time.time()

    for count, path in enumerate(
        root.iterdir(),
        start=1,
    ):
        if count > MAX_WORKSPACE_ENTRIES:
            raise RuntimeError(
                "Workspace reconciliation limit exceeded."
            )

        match = WORKSPACE_PATTERN.fullmatch(
            path.name
        )

        if not match:
            continue

        try:
            metadata = path.lstat()

            if not stat.S_ISDIR(metadata.st_mode):
                continue

            attributes = getattr(
                metadata,
                "st_file_attributes",
                0,
            )

            reparse_flag = getattr(
                stat,
                "FILE_ATTRIBUTE_REPARSE_POINT",
                0x400,
            )

            if attributes & reparse_flag:
                continue

            resolved_path = path.resolve(
                strict=True
            )

            if resolved_path.parent != root:
                continue

            workspace_id = UUID(
                hex=match.group(1)
            )

            if workspace_id in registered_ids:
                continue

            if resolved_path in registered_paths:
                continue

            age = current_time - max(
                metadata.st_mtime,
                metadata.st_ctime,
            )

            if age < MIN_ORPHAN_AGE_SECONDS:
                continue

            candidates.append(resolved_path)

        except (OSError, RuntimeError, ValueError):
            continue

    return sorted(candidates)