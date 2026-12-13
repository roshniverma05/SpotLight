
from src.analysis.models import Finding
from src.models.repository import RepositoryWorkspace


class TestAnalysisError(RuntimeError):
    """Raised when standalone test analysis is not available."""


def run_test_analysis(
    workspace: RepositoryWorkspace,
) -> list[Finding]:
    """Standalone test analysis is not yet integrated with the workflow."""
    raise TestAnalysisError(
        "Standalone test analysis is not integrated yet. "
        "Candidate verification is handled by the Docker sandbox."
    )
