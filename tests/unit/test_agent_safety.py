
import pytest

from src.agents.patching import validate_patch
from src.sandbox.runner import (
    _contains_test_files,
    _verification_plans,
    run_sandbox_verification,
)


def make_patch(path="src/example.py"):
    return (
        f"diff --git a/{path} b/{path}\n"
        "index 1111111..2222222 100644\n"
        f"--- a/{path}\n"
        f"+++ b/{path}\n"
        "@@ -1 +1 @@\n"
        "-value = 1\n"
        "+value = 2\n"
    )


def test_accepts_valid_patch():
    validate_patch(make_patch())


@pytest.mark.parametrize(
    "path",
    [
        "../outside.py",
        "/absolute.py",
        r"C:\outside.py",
        ".git/config",
        ".env",
        "secrets/private.key",
    ],
)
def test_rejects_unsafe_patch_paths(path):
    with pytest.raises(ValueError):
        validate_patch(make_patch(path))


def test_rejects_empty_patch():
    with pytest.raises(ValueError):
        validate_patch("")


def test_rejects_binary_patch():
    with pytest.raises(ValueError):
        validate_patch(
            "diff --git a/file.bin b/file.bin\n"
            "GIT binary patch\n"
        )


def test_python_repository_without_tests(tmp_path):
    (tmp_path / "app.py").write_text("value = 42\n")

    plans = _verification_plans(tmp_path)
    python_plans = [p for p in plans if p[0].startswith(
        "autopatch-python-sandbox"
    )]

    assert len(python_plans) == 1
    assert "compileall" in python_plans[0][1]
    assert "NO_TESTS_DETECTED" in python_plans[0][1]


def test_python_repository_with_tests(tmp_path):
    (tmp_path / "app.py").write_text("value = 42\n")
    (tmp_path / "test_app.py").write_text(
        "def test_value():\n    assert 42 == 42\n"
    )

    plans = _verification_plans(tmp_path)
    python_plans = [p for p in plans if p[0].startswith(
        "autopatch-python-sandbox"
    )]

    assert len(python_plans) == 1
    assert "pytest -q" in python_plans[0][1]


def test_finds_tests_in_tests_directory(tmp_path):
    test_dir = tmp_path / "tests"
    test_dir.mkdir()
    (test_dir / "check.py").write_text("pass\n")

    assert _contains_test_files(tmp_path, (".py",))


def test_unsupported_repository_is_inconclusive(tmp_path):
    (tmp_path / "README.md").write_text("Documentation")

    result = run_sandbox_verification(tmp_path)

    assert result["status"] == "inconclusive"
    assert result["plans"] == []
