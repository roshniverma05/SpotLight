from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest

from src.models.repository import RepositoryRef
from src.repository import acquisition


@pytest.fixture
def acquisition_setup(monkeypatch, tmp_path):

    db = MagicMock()
    user_id = uuid4()
    workspace_id = uuid4()
    commit_sha = "a" * 40

    repository = RepositoryRef(
        provider="github",
        owner="test-owner",
        repository="test-repo",
    )

    workspace_path = tmp_path / f"repo_{workspace_id.hex}"
    workspace_path.mkdir()

    record = SimpleNamespace(id=uuid4())

    lock = MagicMock()

    clone = MagicMock(
        return_value=(
            workspace_id,
            workspace_path,
            commit_sha,
        )
    )

    monkeypatch.setattr(
        acquisition,
        "_lock_repository_acquisition",
        lock,
    )

    monkeypatch.setattr(
        acquisition,
        "get_github_repository",
        lambda **kwargs: {"default_branch": "main"},
    )

    monkeypatch.setattr(
        acquisition,
        "get_github_repository_current_commit",
        lambda **kwargs: commit_sha,
    )

    monkeypatch.setattr(
        acquisition,
        "_find_repository_record",
        lambda **kwargs: record,
    )

    monkeypatch.setattr(
        acquisition,
        "_find_repository_version",
        lambda **kwargs: None,
    )

    monkeypatch.setattr(
        acquisition,
        "_clone_repository",
        clone,
    )

    monkeypatch.setattr(
        acquisition,
        "validate_workspace_integrity",
        lambda path, sha: Path(path),
    )

    def acquire():
        return acquisition.acquire_or_reuse_repository(
            db=db,
            user_id=user_id,
            repository=repository,
            access_token="mock-token",
        )

    return SimpleNamespace(
        db=db,
        user_id=user_id,
        repository=repository,
        workspace_id=workspace_id,
        workspace_path=workspace_path,
        commit_sha=commit_sha,
        lock=lock,
        clone=clone,
        acquire=acquire,
    )


def test_successful_acquisition(acquisition_setup):

    setup = acquisition_setup

    result = setup.acquire()

    assert result.workspace_id == setup.workspace_id
    assert result.commit_sha == setup.commit_sha
    assert setup.workspace_path.exists()

    setup.lock.assert_called_once()
    setup.clone.assert_called_once()
    setup.db.flush.assert_called_once()
    setup.db.commit.assert_called_once()
    setup.db.rollback.assert_not_called()


def test_existing_workspace_reused(
    acquisition_setup,
    monkeypatch,
):

    setup = acquisition_setup

    version = SimpleNamespace(
        workspace_id=setup.workspace_id,
        workspace_path=str(setup.workspace_path),
        commit_sha=setup.commit_sha,
    )

    monkeypatch.setattr(
        acquisition,
        "_find_repository_version",
        lambda **kwargs: version,
    )

    result = setup.acquire()

    assert result.workspace_id == setup.workspace_id

    setup.clone.assert_not_called()
    setup.db.commit.assert_called_once()


def test_invalid_workspace_replaced(
    acquisition_setup,
    monkeypatch,
):

    setup = acquisition_setup

    version = SimpleNamespace(
        workspace_id=uuid4(),
        workspace_path="invalid-workspace",
        commit_sha=setup.commit_sha,
    )

    monkeypatch.setattr(
        acquisition,
        "_find_repository_version",
        lambda **kwargs: version,
    )

    monkeypatch.setattr(
        acquisition,
        "_existing_managed_workspace",
        lambda version: None,
    )

    result = setup.acquire()

    assert result.workspace_id == setup.workspace_id
    assert version.workspace_id == setup.workspace_id
    assert version.workspace_path == str(
        setup.workspace_path
    )

    setup.clone.assert_called_once()
    setup.db.commit.assert_called_once()


def test_remote_commit_mismatch_cleanup(
    acquisition_setup,
):

    setup = acquisition_setup

    setup.clone.return_value = (
        setup.workspace_id,
        setup.workspace_path,
        "b" * 40,
    )

    with pytest.raises(
        RuntimeError,
        match="Repository changed during acquisition",
    ):
        setup.acquire()

    assert not setup.workspace_path.exists()

    setup.db.rollback.assert_called_once()
    setup.db.commit.assert_not_called()


def test_database_flush_failure_cleanup(
    acquisition_setup,
):

    setup = acquisition_setup

    setup.db.flush.side_effect = RuntimeError(
        "Database flush failed"
    )

    with pytest.raises(
        RuntimeError,
        match="Database flush failed",
    ):
        setup.acquire()

    assert not setup.workspace_path.exists()

    setup.db.rollback.assert_called_once()
    setup.db.commit.assert_not_called()


def test_integrity_failure_cleanup(
    acquisition_setup,
    monkeypatch,
):

    setup = acquisition_setup

    def reject_workspace(path, sha):
        raise ValueError("Workspace integrity failed")

    monkeypatch.setattr(
        acquisition,
        "validate_workspace_integrity",
        reject_workspace,
    )

    with pytest.raises(
        ValueError,
        match="Workspace integrity failed",
    ):
        setup.acquire()

    assert not setup.workspace_path.exists()

    setup.db.rollback.assert_called_once()
    setup.db.commit.assert_not_called()


def test_uncertain_commit_preserves_workspace(
    acquisition_setup,
):

    setup = acquisition_setup

    setup.db.commit.side_effect = RuntimeError(
        "Database connection lost during commit"
    )

    with pytest.raises(
        RuntimeError,
        match="Database connection lost",
    ):
        setup.acquire()

    assert setup.workspace_path.exists()

    setup.db.rollback.assert_called_once()


def test_lock_failure_prevents_cloning(
    acquisition_setup,
):

    setup = acquisition_setup

    setup.lock.side_effect = RuntimeError(
        "Acquisition lock failed"
    )

    with pytest.raises(
        RuntimeError,
        match="Acquisition lock failed",
    ):
        setup.acquire()

    setup.clone.assert_not_called()
    setup.db.commit.assert_not_called()
    setup.db.rollback.assert_called_once()


def test_lock_key_is_deterministic(
    acquisition_setup,
    monkeypatch,
):

    setup = acquisition_setup

    monkeypatch.undo()

    db = MagicMock()

    acquisition._lock_repository_acquisition(
        db,
        setup.user_id,
        setup.repository,
    )

    first_key = db.execute.call_args.args[1]["lock_key"]

    acquisition._lock_repository_acquisition(
        db,
        setup.user_id,
        setup.repository,
    )

    second_key = db.execute.call_args.args[1]["lock_key"]

    assert first_key == second_key
    assert -(2**63) <= first_key < 2**63