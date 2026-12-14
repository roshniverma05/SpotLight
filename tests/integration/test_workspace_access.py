from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import HTTPException

from config.settings import settings
from src.repository.workspace import get_latest_workspace
from git import Repo

class FakeDB:

    def __init__(self, row=None):
        self.row = row
        self.statement = None

    def execute(self, statement):
        self.statement = statement
        return self

    def first(self):
        return self.row


@pytest.fixture
def managed_root(tmp_path, monkeypatch):

    root = tmp_path / "workspace"
    root.mkdir()

    monkeypatch.setattr(
        settings,
        "WORKSPACE_DIR",
        root,
    )

    return root


def make_workspace_record(workspace_path):

    user_id = uuid4()
    workspace_id = uuid4()
    repository_id = uuid4()

    record = SimpleNamespace(
        id=repository_id,
        user_id=user_id,
        provider="github",
        owner="example-owner",
        repository="example-repo",
    )

    version = SimpleNamespace(
        repository_id=repository_id,
        workspace_id=workspace_id,
        workspace_path=str(workspace_path),
        commit_sha="abcdef1234567",
    )

    return user_id, workspace_id, FakeDB(
        row=(record, version)
    )


def test_missing_workspace_returns_404():

    db = FakeDB()

    with pytest.raises(HTTPException) as exc:
        get_latest_workspace(
            db=db,
            user_id=uuid4(),
            owner="example-owner",
            repository="example-repo",
        )

    assert exc.value.status_code == 404


def test_existing_workspace_returns_repository_workspace(
    managed_root,
):
    workspace_path = managed_root / "repo"
    workspace_path.mkdir()

    with Repo.init(workspace_path) as repo:
        with repo.config_writer() as config:
            config.set_value("user", "name", "SpotLight Test")
            config.set_value("user", "email", "test@example.com")

        (workspace_path / "app.py").write_text(
            "print('hello')\n",
            encoding="utf-8",
        )

        repo.index.add(["app.py"])
        commit_sha = repo.index.commit("Initial commit").hexsha

    user_id, workspace_id, db = make_workspace_record(
        workspace_path
    )

    db.row[1].commit_sha = commit_sha

    result = get_latest_workspace(
        db=db,
        user_id=user_id,
        owner="example-owner",
        repository="example-repo",
    )

    assert result.workspace_id == workspace_id
    assert result.repository.owner == "example-owner"
    assert result.repository.repository == "example-repo"
    assert result.workspace_path == workspace_path.resolve()
    assert result.commit_sha == commit_sha

    # A modified workspace must no longer be accessible.
    (workspace_path / "app.py").write_text(
        "modified",
        encoding="utf-8",
    )

    with pytest.raises(HTTPException) as exc:
        get_latest_workspace(
            db=db,
            user_id=user_id,
            owner="example-owner",
            repository="example-repo",
        )

    assert exc.value.status_code == 409

def test_workspace_outside_managed_root_is_rejected(
    managed_root,
    tmp_path,
):

    outside_path = tmp_path / "outside"
    outside_path.mkdir()

    user_id, _, db = make_workspace_record(
        outside_path
    )

    with pytest.raises(HTTPException) as exc:
        get_latest_workspace(
            db=db,
            user_id=user_id,
            owner="example-owner",
            repository="example-repo",
        )

    assert exc.value.status_code == 404


def test_deleted_workspace_is_rejected(managed_root):

    missing_path = managed_root / "deleted-repo"

    user_id, _, db = make_workspace_record(
        missing_path
    )

    with pytest.raises(HTTPException) as exc:
        get_latest_workspace(
            db=db,
            user_id=user_id,
            owner="example-owner",
            repository="example-repo",
        )

    assert exc.value.status_code == 404


def test_managed_root_itself_is_rejected(managed_root):

    user_id, _, db = make_workspace_record(
        managed_root
    )

    with pytest.raises(HTTPException) as exc:
        get_latest_workspace(
            db=db,
            user_id=user_id,
            owner="example-owner",
            repository="example-repo",
        )

    assert exc.value.status_code == 404


def test_workspace_file_is_rejected(managed_root):

    file_path = managed_root / "not-a-repository.txt"
    file_path.write_text("test", encoding="utf-8")

    user_id, _, db = make_workspace_record(
        file_path
    )

    with pytest.raises(HTTPException) as exc:
        get_latest_workspace(
            db=db,
            user_id=user_id,
            owner="example-owner",
            repository="example-repo",
        )

    assert exc.value.status_code == 404