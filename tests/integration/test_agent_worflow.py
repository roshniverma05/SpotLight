
from unittest.mock import patch

import pytest

from src.agents import workflow


@pytest.mark.parametrize(
    "sandbox_status",
    ["failed", "inconclusive", "unavailable"],
)
def test_verification_failure_never_marks_candidate_verified(
    sandbox_status,
):
    fake_result = {
        "status": sandbox_status,
        "exit_code": None,
        "summary": "Verification did not pass.",
        "logs": "",
    }

    with patch.object(
        workflow,
        "run_sandbox_verification",
        return_value=fake_result,
    ):
        result = workflow.verify_patch_node(
            {"candidate_path": "candidate"}
        )

    assert result["status"] == "verification_not_passed"
    assert result["verification"]["status"] == sandbox_status


def test_successful_verification_marks_candidate_verified():
    fake_result = {
        "status": "passed",
        "exit_code": 0,
        "summary": "Checks passed.",
        "logs": "",
    }

    with patch.object(
        workflow,
        "run_sandbox_verification",
        return_value=fake_result,
    ):
        result = workflow.verify_patch_node(
            {"candidate_path": "candidate"}
        )

    assert result["status"] == "verified"
    assert result["verification"]["status"] == "passed"


def test_sandbox_exception_is_handled_safely():
    with patch.object(
        workflow,
        "run_sandbox_verification",
        side_effect=RuntimeError("internal details"),
    ):
        result = workflow.verify_patch_node(
            {"candidate_path": "candidate"}
        )

    assert result["status"] == "verification_not_passed"
    assert result["verification"]["status"] == "unavailable"
    assert "internal details" not in result["verification"]["summary"]
