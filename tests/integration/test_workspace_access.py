
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import HTTPException

from src.repository.workspace import get_latest_workspace


class FakeDB:
    def __init__(self, row=None):
        self.row = row
        self.statement = None

    def execute(self, statement):
        self.statement = statement
        return self

    def first(self):
        return self.row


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


def test_existing_workspace_returns_repository_workspace(tmp_path):
    user_id = uuid4()
    workspace_id = uuid4()
    repository_id = uuid4()

    workspace_path = tmp_path / "repo"
    workspace_path.mkdir()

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

    db = FakeDB(row=(record, version))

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
    assert result.commit_sha == "abcdef1234567"
