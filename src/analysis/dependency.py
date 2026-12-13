
"""Safe dependency vulnerability analysis for repository workspaces."""

import json
import logging
import os
import subprocess
import sys
import tempfile

from dataclasses import dataclass, field
from pathlib import Path

from packaging.requirements import Requirement, InvalidRequirement
from packaging.utils import canonicalize_name
from packaging.version import Version, InvalidVersion

from src.analysis.models import Finding
from src.models.repository import RepositoryWorkspace


logger = logging.getLogger(__name__)


MAX_MANIFEST_SIZE = 1_000_000
MAX_MANIFESTS = 50
MAX_DEPENDENCIES = 500
MAX_SCANNED_DIRECTORIES = 5000
AUDIT_TIMEOUT = 120


IGNORED_DIRECTORIES = {
    ".git",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    "node_modules",
    "dist",
    "build",
    "vendor",
    ".idea",
    ".vscode",
    ".next",
    "coverage",
    "target",
}


UNSUPPORTED_MANIFESTS = {
    "pyproject.toml",
    "poetry.lock",
    "pipfile",
    "pipfile.lock",
    "uv.lock",
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "go.mod",
    "go.sum",
    "cargo.toml",
    "cargo.lock",
    "composer.json",
    "composer.lock",
    "gemfile",
    "gemfile.lock",
}


@dataclass
class DependencyAnalysisResult:
    """Findings and warnings produced by dependency analysis."""

    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class PinnedDependency:
    """A safely parsed dependency declaration."""

    name: str
    version: str
    manifest_path: str
    line_number: int


def _is_safe_path(
    path: Path,
    workspace_path: Path,
) -> bool:
    """Reject symlinks and paths outside the repository."""

    try:
        relative = path.relative_to(workspace_path)

        current = workspace_path

        for part in relative.parts:
            current = current / part

            if current.is_symlink():
                return False

            is_junction = getattr(
                current, "is_junction", None
            )

            if is_junction and is_junction():
                return False

        path.resolve(strict=True).relative_to(
            workspace_path
        )

        return True

    except (OSError, ValueError, RuntimeError):
        return False


def _discover_manifests(
    workspace_path: Path,
) -> tuple[list[Path], list[str]]:
    """Discover supported manifests using bounded traversal."""

    manifests: list[Path] = []
    warnings: list[str] = []

    directory_count = 0

    def on_walk_error(error: OSError) -> None:
        warnings.append(
            "A repository directory could not be inspected."
        )

    for root, directories, files in os.walk(
        workspace_path,
        topdown=True,
        followlinks=False,
        onerror=on_walk_error,
    ):
        directory_count += 1

        if directory_count > MAX_SCANNED_DIRECTORIES:
            warnings.append(
                "Dependency manifest discovery reached "
                "its directory traversal limit."
            )
            break

        root_path = Path(root)

        directories[:] = sorted(
            directory
            for directory in directories
            if directory.lower() not in IGNORED_DIRECTORIES
            and _is_safe_path(
                root_path / directory,
                workspace_path,
            )
        )

        for filename in sorted(files):

            path = root_path / filename

            if not _is_safe_path(
                path,
                workspace_path,
            ):
                continue

            if not path.is_file():
                continue

            relative_path = path.relative_to(
                workspace_path
            ).as_posix()

            name = filename.lower()

            in_requirements_directory = any(
                part.lower() == "requirements"
                for part in path.relative_to(
                    workspace_path
                ).parts[:-1]
            )

            supported = (
                name.startswith("requirements")
                and name.endswith(".txt")
            ) or (
                in_requirements_directory
                and name.endswith(".txt")
            )

            if supported:

                if len(manifests) >= MAX_MANIFESTS:
                    warnings.append(
                        "Dependency manifest limit reached; "
                        "additional manifests were not audited."
                    )

                    return manifests, warnings

                manifests.append(path)

            elif name in UNSUPPORTED_MANIFESTS:
                warnings.append(
                    f"Unsupported dependency manifest: "
                    f"{relative_path}. "
                    "Its dependencies were not audited."
                )

    return manifests, warnings


def _parse_manifest(
    manifest: Path,
    workspace_path: Path,
) -> tuple[list[PinnedDependency], list[str]]:
    """Extract exact package versions without dependency resolution."""

    dependencies: list[PinnedDependency] = []
    warnings: list[str] = []

    relative_path = manifest.relative_to(
        workspace_path
    ).as_posix()

    try:
        if not _is_safe_path(
            manifest,
            workspace_path,
        ):
            raise ValueError("Unsafe manifest path")

        if manifest.stat().st_size > MAX_MANIFEST_SIZE:
            return [], [
                f"Manifest skipped because it exceeds "
                f"the size limit: {relative_path}."
            ]

        with manifest.open("rb") as file:
            raw = file.read(MAX_MANIFEST_SIZE + 1)

        if len(raw) > MAX_MANIFEST_SIZE:
            return [], [
                f"Manifest exceeds the size limit: "
                f"{relative_path}."
            ]

        content = raw.decode("utf-8-sig")

    except (OSError, UnicodeError, ValueError):
        return [], [
            f"Could not safely read manifest: "
            f"{relative_path}."
        ]

    continuation = False

    for line_number, raw_line in enumerate(
        content.splitlines(),
        start=1,
    ):
        line = raw_line.strip()

        location = f"{relative_path}:{line_number}"

        if continuation:
            continuation = line.endswith("\\")
            continue

        if not line or line.startswith("#"):
            continue

        if line.endswith("\\"):
            continuation = True

            warnings.append(
                f"Multiline requirement skipped at {location}."
            )
            continue

        if line.startswith("-"):
            warnings.append(
                f"Requirement directive skipped at {location}. "
                "Includes, indexes, constraints and editable "
                "installations are not followed."
            )
            continue

        # Remove ordinary inline comments.
        if " #" in line:
            line = line.split(" #", 1)[0].strip()

        try:
            requirement = Requirement(line)

        except InvalidRequirement:
            warnings.append(
                f"Unsupported requirement at {location}."
            )
            continue

        if requirement.url is not None:
            warnings.append(
                f"Direct URL or repository dependency "
                f"skipped at {location}."
            )
            continue

        if requirement.marker is not None:
            warnings.append(
                f"Conditional dependency skipped at {location}; "
                "the target environment is not established."
            )
            continue

        if requirement.extras:
            warnings.append(
                f"Optional dependency extras are not "
                f"resolved at {location}."
            )

        specifiers = list(requirement.specifier)

        if (
            len(specifiers) != 1
            or specifiers[0].operator != "=="
            or "*" in specifiers[0].version
        ):
            warnings.append(
                f"Unpinned dependency skipped at {location}."
            )
            continue

        try:
            version = str(
                Version(specifiers[0].version)
            )

        except InvalidVersion:
            warnings.append(
                f"Invalid package version at {location}."
            )
            continue

        dependencies.append(
            PinnedDependency(
                name=canonicalize_name(requirement.name),
                version=version,
                manifest_path=relative_path,
                line_number=line_number,
            )
        )

    return dependencies, warnings


def _audit_dependencies(
    dependencies: list[PinnedDependency],
) -> DependencyAnalysisResult:
    """Audit sanitized exact pins without invoking pip resolution."""

    result = DependencyAnalysisResult()

    locations: dict[
        tuple[str, str],
        list[PinnedDependency],
    ] = {}

    for dependency in dependencies:

        key = (
            dependency.name,
            dependency.version,
        )

        locations.setdefault(
            key, []
        ).append(dependency)

    # Keep conflicting versions in separate audit batches.
    # This avoids combining different versions of the same
    # package into a single requirements file.

    batches: list[dict[str, str]] = []

    for name, version in sorted(locations):

        for batch in batches:
            if name not in batch:
                batch[name] = version
                break

        else:
            batches.append({name: version})

    deadline = __import__("time").monotonic() + AUDIT_TIMEOUT

    for batch in batches:

        remaining_time = (
            deadline - __import__("time").monotonic()
        )

        if remaining_time <= 0:
            result.warnings.append(
                "Dependency audit reached its total time limit. "
                "Remaining batches were not checked."
            )
            break

        try:
            with tempfile.TemporaryDirectory(
                prefix="spotlight-audit-"
            ) as temporary_directory:

                temp_path = Path(temporary_directory)

                requirements_path = (
                    temp_path / "sanitized-requirements.txt"
                )

                requirements_path.write_text(
                    "\n".join(
                        f"{name}=={version}"
                        for name, version in sorted(
                            batch.items()
                        )
                    ) + "\n",
                    encoding="utf-8",
                )

                command = [
                    sys.executable,
                    "-I",
                    "-m",
                    "pip_audit",
                    "--format=json",
                    "--requirement",
                    str(requirements_path),
                    "--no-deps",
                    "--disable-pip",
                    "--progress-spinner=off",
                    "--vulnerability-service=pypi",
                ]

                completed = subprocess.run(
                    command,
                    cwd=temp_path,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=remaining_time,
                    check=False,
                )

        except subprocess.TimeoutExpired:
            result.warnings.append(
                "Dependency vulnerability lookup timed out. "
                "Coverage is incomplete."
            )
            break

        except OSError:
            result.warnings.append(
                "Dependency scanner could not be executed."
            )
            break

        try:
            payload = json.loads(completed.stdout)

            audited_dependencies = (
                payload.get("dependencies")
                if isinstance(payload, dict)
                else payload
            )

            if not isinstance(
                audited_dependencies, list
            ):
                raise ValueError("Invalid audit result")

        except (ValueError, TypeError):
            result.warnings.append(
                "Dependency scanner did not return valid "
                "results for an audit batch."
            )
            continue

        reported: set[tuple[str, str]] = set()

        batch_keys = set(batch.items())

        batch_findings = 0

        for audited in audited_dependencies:

            if not isinstance(audited, dict):
                continue

            name = canonicalize_name(
                str(audited.get("name", ""))
            )

            if audited.get("skip_reason"):
                result.warnings.append(
                    f"Vulnerability lookup skipped package "
                    f"{name}."
                )
                continue

            try:
                version = str(
                    Version(str(audited.get("version", "")))
                )

            except InvalidVersion:
                continue

            key = (name, version)

            if key not in batch_keys:
                continue

            vulnerabilities = audited.get("vulns")

            if not isinstance(vulnerabilities, list):
                continue

            reported.add(key)

            for vulnerability in vulnerabilities:

                if not isinstance(vulnerability, dict):
                    result.warnings.append(
                        f"Invalid advisory data for {name}."
                    )
                    continue

                advisory_id = str(
                    vulnerability.get("id")
                    or "unknown-advisory"
                )

                aliases = (
                    vulnerability.get("aliases") or []
                )

                fix_versions = (
                    vulnerability.get("fix_versions") or []
                )

                description = str(
                    vulnerability.get("description")
                    or "A known vulnerability was reported "
                    "for this dependency version."
                )

                evidence = [
                    f"Package: {name}",
                    f"Declared version: {version}",
                    f"Advisory: {advisory_id}",
                ]

                if aliases:
                    evidence.append(
                        "Aliases: "
                        + ", ".join(map(str, aliases))
                    )

                if fix_versions:
                    evidence.append(
                        "Reported fix versions: "
                        + ", ".join(map(str, fix_versions))
                    )

                else:
                    evidence.append(
                        "No fix version reported."
                    )

                for dependency in locations[key]:

                    result.findings.append(
                        Finding(
                            category="dependency_vulnerability",
                            severity="unknown",
                            title=(
                                f"Vulnerable dependency: "
                                f"{name}=={version}"
                            ),
                            description=description,
                            file_path=dependency.manifest_path,
                            line_start=dependency.line_number,
                            line_end=dependency.line_number,
                            rule_id=advisory_id,
                            analyzer="pip-audit",
                            evidence="; ".join(evidence),
                        )
                    )

                    batch_findings += 1

        missing = batch_keys - reported

        for name, version in sorted(missing):
            result.warnings.append(
                f"No complete audit result for "
                f"{name}=={version}."
            )

        if completed.returncode not in {0, 1}:
            result.warnings.append(
                "Dependency scanner returned an "
                "unexpected exit status."
            )

        elif completed.returncode == 1 and not batch_findings:
            result.warnings.append(
                "Dependency scanner returned a nonzero "
                "status without vulnerability findings."
            )

    return result


def run_dependency_analysis(
    workspace: RepositoryWorkspace,
) -> DependencyAnalysisResult:
    """Audit explicitly pinned Python dependencies safely."""

    result = DependencyAnalysisResult()

    try:
        workspace_path = Path(
            workspace.workspace_path
        ).resolve(strict=True)

    except (OSError, RuntimeError):
        return DependencyAnalysisResult(
            warnings=[
                "Dependency analysis skipped: "
                "repository workspace is unavailable."
            ]
        )

    if not workspace_path.is_dir():
        return DependencyAnalysisResult(
            warnings=[
                "Dependency analysis skipped: "
                "repository workspace is unavailable."
            ]
        )

    manifests, discovery_warnings = (
        _discover_manifests(workspace_path)
    )

    result.warnings.extend(discovery_warnings)

    if not manifests:
        result.warnings.append(
            "No supported Python requirements "
            "manifests were found."
        )

        return result

    dependencies: list[PinnedDependency] = []

    for manifest in manifests:

        parsed, warnings = _parse_manifest(
            manifest,
            workspace_path,
        )

        result.warnings.extend(warnings)

        available = (
            MAX_DEPENDENCIES - len(dependencies)
        )

        if len(parsed) > available:
            dependencies.extend(parsed[:available])

            result.warnings.append(
                "Dependency declaration limit reached. "
                "Additional declarations were not audited."
            )
            break

        dependencies.extend(parsed)

    if not dependencies:
        result.warnings.append(
            "No safely auditable pinned dependencies "
            "were found."
        )

        return result

    logger.info(
        "Dependency analysis started: "
        "manifests=%d pinned_declarations=%d",
        len(manifests),
        len(dependencies),
    )

    audit_result = _audit_dependencies(
        dependencies
    )

    result.findings.extend(
        audit_result.findings
    )

    result.warnings.extend(
        audit_result.warnings
    )

    result.warnings.append(
        "Dependency analysis covers explicitly pinned "
        "Python package declarations only. Unlisted "
        "transitive dependencies, conditional dependencies "
        "and unsupported ecosystems are not verified."
    )

    result.warnings = list(
        dict.fromkeys(result.warnings)
    )

    logger.info(
        "Dependency analysis completed: "
        "findings=%d warnings=%d",
        len(result.findings),
        len(result.warnings),
    )

    return result
