import pytest
from git import Repo

from config.settings import settings
from src.repository.integrity import (
    WorkspaceIntegrityError,
    validate_workspace_integrity,
)


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    monkeypatch.setattr(
        settings, "WORKSPACE_DIR", tmp_path
    )

    path = tmp_path / "repo_test"
    path.mkdir()

    with Repo.init(path) as repo:
        with repo.config_writer() as config:
            config.set_value("user", "name", "Test")
            config.set_value(
                "user", "email", "test@example.com"
            )

        (path / ".gitignore").write_text(
            "*.log\n__pycache__/\n.env\n",
            encoding="utf-8",
        )

        (path / "app.py").write_text(
            "print('hello')\n",
            encoding="utf-8",
        )

        repo.index.add([".gitignore", "app.py"])
        commit_sha = repo.index.commit(
            "Initial commit"
        ).hexsha

    return path, commit_sha


def test_clean_workspace_allowed(workspace):
    path, sha = workspace

    assert validate_workspace_integrity(
        path, sha
    ) == path.resolve()


@pytest.mark.parametrize(
    "filename",
    [
        "debug.log",
        ".env",
        "__pycache__/app.pyc",
    ],
)
def test_ignored_file_rejected(workspace, filename):
    path, sha = workspace

    ignored_file = path / filename
    ignored_file.parent.mkdir(
        parents=True, exist_ok=True
    )
    ignored_file.write_text(
        "test content", encoding="utf-8"
    )

    with pytest.raises(
        WorkspaceIntegrityError,
        match="ignored, untracked files",
    ):
        validate_workspace_integrity(path, sha)


def test_tracked_ignored_file_allowed(workspace):
    path, _ = workspace

    (path / "tracked.log").write_text(
        "tracked content", encoding="utf-8"
    )

    with Repo(path) as repo:
        repo.git.add("-f", "tracked.log")
        sha = repo.index.commit(
            "Track ignored file"
        ).hexsha

    assert validate_workspace_integrity(
        path, sha
    ) == path.resolve()