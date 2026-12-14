from git import Repo
import pytest

from config.settings import settings
from src.repository.integrity import (
    WorkspaceIntegrityError,
    validate_workspace_integrity,
)


@pytest.fixture
def repository(tmp_path, monkeypatch):
    root = tmp_path / "workspace"
    root.mkdir()

    monkeypatch.setattr(settings, "WORKSPACE_DIR", root)

    path = root / "repo"
    path.mkdir()

    repo = Repo.init(path)

    with repo.config_writer() as config:
        config.set_value("user", "name", "SpotLight Test")
        config.set_value("user", "email", "test@example.com")

    source = path / "app.py"
    source.write_text("print('hello')\n", encoding="utf-8")

    repo.index.add(["app.py"])
    commit = repo.index.commit("Initial commit")

    yield path, repo, commit.hexsha

    repo.close()


def test_clean_repository(repository):
    path, _, sha = repository

    assert validate_workspace_integrity(path, sha) == path.resolve()


def test_commit_mismatch(repository):
    path, _, _ = repository

    with pytest.raises(WorkspaceIntegrityError):
        validate_workspace_integrity(path, "0" * 40)


def test_modified_source(repository):
    path, _, sha = repository

    (path / "app.py").write_text("modified", encoding="utf-8")

    with pytest.raises(WorkspaceIntegrityError):
        validate_workspace_integrity(path, sha)


def test_untracked_file(repository):
    path, _, sha = repository

    (path / "unexpected.py").write_text("test", encoding="utf-8")

    with pytest.raises(WorkspaceIntegrityError):
        validate_workspace_integrity(path, sha)


def test_staged_changes(repository):
    path, repo, sha = repository

    (path / "app.py").write_text("modified", encoding="utf-8")
    repo.index.add(["app.py"])

    with pytest.raises(WorkspaceIntegrityError):
        validate_workspace_integrity(path, sha)


def test_deleted_source(repository):
    path, _, sha = repository

    (path / "app.py").unlink()

    with pytest.raises(WorkspaceIntegrityError):
        validate_workspace_integrity(path, sha)


def test_invalid_commit_sha(repository):
    path, _, _ = repository

    with pytest.raises(WorkspaceIntegrityError):
        validate_workspace_integrity(path, "invalid")


def test_non_git_directory(repository):
    path, _, sha = repository

    other = path.parent / "non-git"
    other.mkdir()

    with pytest.raises(WorkspaceIntegrityError):
        validate_workspace_integrity(other, sha)