import ast
import json
import os
import re
import stat
import time
import tomllib
from pathlib import Path

from src.models.repository import RepositoryWorkspace
from src.models.repository_profile import RepositoryProfile
from src.repository.integrity import validate_workspace_integrity


MAX_FILES = 20_000
MAX_DIRECTORIES = 5_000
MAX_ENTRIES = 100_000
MAX_FILE_BYTES = 2_000_000
MAX_TOTAL_READ_BYTES = 64_000_000
MAX_DISCOVERY_SECONDS = 60


IGNORED_DIRECTORIES = {
    ".git",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "__pycache__",
    ".idea",
    ".vscode",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    ".next",
    ".nuxt",
    "dist",
    "build",
    "target",
    "coverage",
    "vendor",
}


LANGUAGE_EXTENSIONS = {
    ".py": "Python",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".java": "Java",
    ".kt": "Kotlin",
    ".kts": "Kotlin",
    ".go": "Go",
    ".rs": "Rust",
    ".c": "C",
    ".h": "C",
    ".cpp": "C++",
    ".cc": "C++",
    ".cxx": "C++",
    ".hpp": "C++",
    ".cs": "C#",
    ".php": "PHP",
    ".rb": "Ruby",
    ".swift": "Swift",
    ".scala": "Scala",
    ".dart": "Dart",
    ".vue": "Vue",
    ".svelte": "Svelte",
}


MANIFEST_FILES = {
    "requirements.txt": ("Python", "pip"),
    "pyproject.toml": ("Python", None),
    "setup.py": ("Python", None),
    "setup.cfg": ("Python", None),
    "Pipfile": ("Python", "pipenv"),
    "Pipfile.lock": ("Python", "pipenv"),
    "poetry.lock": ("Python", "Poetry"),
    "uv.lock": ("Python", "uv"),
    "package.json": (None, None),
    "package-lock.json": (None, "npm"),
    "npm-shrinkwrap.json": (None, "npm"),
    "yarn.lock": (None, "yarn"),
    "pnpm-lock.yaml": (None, "pnpm"),
    "bun.lock": (None, "Bun"),
    "bun.lockb": (None, "Bun"),
    "pom.xml": ("Java", "maven"),
    "build.gradle": ("Java", "gradle"),
    "build.gradle.kts": (None, "gradle"),
    "go.mod": ("Go", "go"),
    "Cargo.toml": ("Rust", "cargo"),
    "composer.json": ("PHP", "Composer"),
    "Gemfile": ("Ruby", "Bundler"),
    "pubspec.yaml": ("Dart", "pub"),
}


FRAMEWORK_INDICATORS = {
    "fastapi": "FastAPI",
    "django": "Django",
    "flask": "Flask",
    "starlette": "Starlette",
    "react": "React",
    "react-dom": "React",
    "next": "Next.js",
    "express": "Express",
    "vue": "Vue",
    "nuxt": "Nuxt",
    "@angular/core": "Angular",
    "@nestjs/core": "NestJS",
    "svelte": "Svelte",
    "@sveltejs/kit": "SvelteKit",
    "spring-boot": "Spring Boot",
    "spring-framework": "Spring",
    "gin": "Gin",
    "github.com/gin-gonic/gin": "Gin",
    "actix-web": "Actix Web",
    "axum": "Axum",
    "rocket": "Rocket",
    "laravel/framework": "Laravel",
    "rails": "Ruby on Rails",
}


TEST_FRAMEWORK_INDICATORS = {
    "pytest": "pytest",
    "unittest": "unittest",
    "jest": "Jest",
    "@jest/core": "Jest",
    "vitest": "Vitest",
    "mocha": "Mocha",
    "cypress": "Cypress",
    "@playwright/test": "Playwright",
    "playwright": "Playwright",
    "junit": "JUnit",
    "junit-jupiter": "JUnit",
    "testng": "TestNG",
    "phpunit/phpunit": "PHPUnit",
    "rspec": "RSpec",
    "xunit": "xUnit",
    "nunit": "NUnit",
}


TEST_CONFIG_FILES = {
    "pytest.ini": "pytest",
    "jest.config.js": "Jest",
    "jest.config.ts": "Jest",
    "jest.config.mjs": "Jest",
    "jest.config.cjs": "Jest",
    "vitest.config.js": "Vitest",
    "vitest.config.ts": "Vitest",
    "playwright.config.js": "Playwright",
    "playwright.config.ts": "Playwright",
    "cypress.config.js": "Cypress",
    "cypress.config.ts": "Cypress",
    "phpunit.xml": "PHPUnit",
    "phpunit.xml.dist": "PHPUnit",
    ".rspec": "RSpec",
}


BUILD_TOOL_FILES = {
    "vite.config.js": "Vite",
    "vite.config.ts": "Vite",
    "vite.config.mjs": "Vite",
    "webpack.config.js": "Webpack",
    "webpack.config.ts": "Webpack",
    "Makefile": "Make",
    "CMakeLists.txt": "CMake",
    "Dockerfile": "Docker",
    "docker-compose.yml": "Docker Compose",
    "docker-compose.yaml": "Docker Compose",
    "compose.yml": "Docker Compose",
    "compose.yaml": "Docker Compose",
    "pom.xml": "Maven",
    "build.gradle": "Gradle",
    "build.gradle.kts": "Gradle",
}


class RepositoryDiscoveryError(RuntimeError):
    """Repository discovery could not be completed safely."""


def _check_deadline(deadline: float) -> None:
    if time.monotonic() >= deadline:
        raise RepositoryDiscoveryError(
            "Repository discovery exceeded its time limit."
        )


def _is_unsafe_path(path: Path) -> bool:
    try:
        metadata = path.lstat()

        if stat.S_ISLNK(metadata.st_mode):
            return True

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

        return bool(attributes & reparse_flag)

    except OSError:
        return True


def _is_inside_root(
    root: Path,
    path: Path,
) -> bool:
    try:
        path.resolve(strict=True).relative_to(root)
        return True

    except (OSError, RuntimeError, ValueError):
        return False


def _iter_repository_files(
    root: Path,
    deadline: float,
):
    pending = [root]

    directory_count = 0
    file_count = 0
    entry_count = 0

    while pending:
        _check_deadline(deadline)

        directory = pending.pop()
        directory_count += 1

        if directory_count > MAX_DIRECTORIES:
            raise RepositoryDiscoveryError(
                "Repository exceeds discovery directory limit."
            )

        if _is_unsafe_path(directory):
            continue

        if not _is_inside_root(root, directory):
            continue

        try:
            with os.scandir(directory) as entries:
                for entry in entries:
                    _check_deadline(deadline)

                    entry_count += 1

                    if entry_count > MAX_ENTRIES:
                        raise RepositoryDiscoveryError(
                            "Repository exceeds discovery entry limit."
                        )

                    path = Path(entry.path)

                    if _is_unsafe_path(path):
                        continue

                    if not _is_inside_root(root, path):
                        continue

                    if entry.is_dir(
                        follow_symlinks=False
                    ):
                        if entry.name.lower() not in (
                            IGNORED_DIRECTORIES
                        ):
                            pending.append(path)

                        continue

                    if not entry.is_file(
                        follow_symlinks=False
                    ):
                        continue

                    file_count += 1

                    if file_count > MAX_FILES:
                        raise RepositoryDiscoveryError(
                            "Repository exceeds discovery file limit."
                        )

                    yield path

        except OSError:
            raise RepositoryDiscoveryError(
                "Repository directory could not be inspected."
            ) from None


class _DiscoveryReader:

    def __init__(
        self,
        root: Path,
        deadline: float,
    ):
        self.root = root
        self.deadline = deadline
        self.total_bytes = 0

    def read(self, path: Path) -> str:
        _check_deadline(self.deadline)

        if _is_unsafe_path(path):
            return ""

        if not _is_inside_root(self.root, path):
            return ""

        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                return ""

            with path.open("rb") as stream:
                content = stream.read(
                    MAX_FILE_BYTES + 1
                )

        except OSError:
            raise RepositoryDiscoveryError(
                "Repository file could not be inspected."
            ) from None

        self.total_bytes += len(content)

        if self.total_bytes > MAX_TOTAL_READ_BYTES:
            raise RepositoryDiscoveryError(
                "Repository exceeds discovery read budget."
            )

        if len(content) > MAX_FILE_BYTES:
            return ""

        return content.decode(
            "utf-8-sig",
            errors="replace",
        )


def _normalize_dependency(name: str) -> str:
    return name.strip().lower().replace("_", "-")


def _detect_dependency(
    dependency: str,
    frameworks: set[str],
    test_frameworks: set[str],
) -> None:

    name = _normalize_dependency(dependency)

    framework = FRAMEWORK_INDICATORS.get(name)

    if framework:
        frameworks.add(framework)

    test_framework = TEST_FRAMEWORK_INDICATORS.get(
        name
    )

    if test_framework:
        test_frameworks.add(test_framework)


def _requirement_name(line: str) -> str | None:
    line = line.strip()

    if not line or line.startswith(("#", "-")):
        return None

    match = re.match(
        r"^([A-Za-z0-9][A-Za-z0-9_.-]*)"
        r"(?=\s|[<>=!~;\[@]|$)",
        line,
    )

    return match.group(1) if match else None


def _detect_python_requirements(
    content: str,
    frameworks: set[str],
    test_frameworks: set[str],
) -> None:

    for line in content.splitlines():
        dependency = _requirement_name(line)

        if dependency:
            _detect_dependency(
                dependency,
                frameworks,
                test_frameworks,
            )


def _detect_python_project(
    content: str,
    frameworks: set[str],
    test_frameworks: set[str],
    package_managers: set[str],
    build_tools: set[str],
) -> None:

    try:
        data = tomllib.loads(content)

    except (ValueError, TypeError, RecursionError):
        return

    project = data.get("project", {})
    tool = data.get("tool", {})
    build_system = data.get("build-system", {})

    if not isinstance(project, dict):
        project = {}

    if not isinstance(tool, dict):
        tool = {}

    if not isinstance(build_system, dict):
        build_system = {}

    if "pytest" in tool:
        test_frameworks.add("pytest")

    if "poetry" in tool:
        package_managers.add("Poetry")

    if "uv" in tool:
        package_managers.add("uv")

    if "pdm" in tool:
        package_managers.add("PDM")

    backend = build_system.get(
        "build-backend",
        "",
    )

    if isinstance(backend, str):
        if backend.startswith("setuptools"):
            build_tools.add("setuptools")

        elif backend.startswith("hatchling"):
            build_tools.add("Hatch")

        elif backend.startswith("poetry"):
            build_tools.add("Poetry")

        elif backend.startswith("flit"):
            build_tools.add("Flit")

    dependencies = project.get(
        "dependencies",
        [],
    )

    if isinstance(dependencies, list):
        for dependency in dependencies:
            if isinstance(dependency, str):
                _detect_python_requirements(
                    dependency,
                    frameworks,
                    test_frameworks,
                )

    optional = project.get(
        "optional-dependencies",
        {},
    )

    if isinstance(optional, dict):
        for group in optional.values():
            if isinstance(group, list):
                for dependency in group:
                    if isinstance(dependency, str):
                        _detect_python_requirements(
                            dependency,
                            frameworks,
                            test_frameworks,
                        )

    dependency_groups = data.get(
        "dependency-groups",
        {},
    )

    if isinstance(dependency_groups, dict):
        for group in dependency_groups.values():
            if isinstance(group, list):
                for dependency in group:
                    if isinstance(dependency, str):
                        _detect_python_requirements(
                            dependency,
                            frameworks,
                            test_frameworks,
                        )

    poetry = tool.get("poetry", {})

    if isinstance(poetry, dict):
        sections = [
            poetry.get("dependencies", {}),
            poetry.get("dev-dependencies", {}),
        ]

        groups = poetry.get("group", {})

        if isinstance(groups, dict):
            for group in groups.values():
                if isinstance(group, dict):
                    sections.append(
                        group.get("dependencies", {})
                    )

        for section in sections:
            if isinstance(section, dict):
                for dependency in section:
                    _detect_dependency(
                        dependency,
                        frameworks,
                        test_frameworks,
                    )


def _detect_json_manifest(
    content: str,
    filename: str,
    frameworks: set[str],
    test_frameworks: set[str],
    package_managers: set[str],
) -> None:

    try:
        data = json.loads(content)

    except (ValueError, TypeError, RecursionError):
        return

    if not isinstance(data, dict):
        return

    for section_name in (
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
        "require",
        "require-dev",
    ):
        section = data.get(section_name, {})

        if not isinstance(section, dict):
            continue

        for dependency in section:
            _detect_dependency(
                dependency,
                frameworks,
                test_frameworks,
            )

    if filename == "package.json":
        manager = data.get("packageManager", "")

        if isinstance(manager, str):
            manager_name = manager.split("@", 1)[0]

            if manager_name in {
                "npm",
                "yarn",
                "pnpm",
                "bun",
            }:
                package_managers.add(
                    "Bun"
                    if manager_name == "bun"
                    else manager_name
                )

        if "jest" in data:
            test_frameworks.add("Jest")


def _detect_python_imports(
    content: str,
    frameworks: set[str],
    test_frameworks: set[str],
) -> None:

    try:
        tree = ast.parse(content)

    except (
        SyntaxError,
        ValueError,
        RecursionError,
    ):
        return

    for node in ast.walk(tree):

        if isinstance(node, ast.Import):
            for alias in node.names:
                dependency = alias.name.split(".")[0]

                _detect_dependency(
                    dependency,
                    frameworks,
                    test_frameworks,
                )

        elif isinstance(node, ast.ImportFrom):
            if node.module and node.level == 0:
                dependency = node.module.split(".")[0]

                _detect_dependency(
                    dependency,
                    frameworks,
                    test_frameworks,
                )


def _detect_other_manifest(
    content: str,
    filename: str,
    frameworks: set[str],
    test_frameworks: set[str],
) -> None:

    if filename == "pom.xml":
        dependencies = re.findall(
            r"<artifactId>\s*([^<]+?)\s*</artifactId>",
            content,
        )

        for dependency in dependencies:
            _detect_dependency(
                dependency,
                frameworks,
                test_frameworks,
            )

            if dependency.startswith("spring-boot-"):
                frameworks.add("Spring Boot")

    elif filename in {
        "build.gradle",
        "build.gradle.kts",
    }:
        dependencies = re.findall(
            r"""["'][\w.\-]+:([\w.\-]+)(?::[^"']*)?["']""",
            content,
        )

        for dependency in dependencies:
            _detect_dependency(
                dependency,
                frameworks,
                test_frameworks,
            )

            if dependency.startswith("spring-boot-"):
                frameworks.add("Spring Boot")

    elif filename == "go.mod":
        dependencies = re.findall(
            r"(?m)^\s*(?:require\s+)?"
            r"([A-Za-z0-9_.-]+/[^\s]+)\s+v\d",
            content,
        )

        for dependency in dependencies:
            _detect_dependency(
                dependency,
                frameworks,
                test_frameworks,
            )

    elif filename in {"Cargo.toml", "Pipfile"}:

        try:
            data = tomllib.loads(content)

        except (
            ValueError,
            TypeError,
            RecursionError,
        ):
            return

        for section_name in (
            "dependencies",
            "dev-dependencies",
            "packages",
            "dev-packages",
        ):
            section = data.get(section_name, {})

            if isinstance(section, dict):
                for dependency in section:
                    _detect_dependency(
                        dependency,
                        frameworks,
                        test_frameworks,
                    )

    elif filename == "Gemfile":
        dependencies = re.findall(
            r"""(?m)^\s*gem\s+["']([^"']+)["']""",
            content,
        )

        for dependency in dependencies:
            _detect_dependency(
                dependency,
                frameworks,
                test_frameworks,
            )


def discover_repository(
    workspace: RepositoryWorkspace,
) -> RepositoryProfile:
    """
    Discover repository technologies using bounded,
    static inspection without executing repository code.
    """

    root = validate_workspace_integrity(
        workspace.workspace_path,
        workspace.commit_sha,
    )

    deadline = (
        time.monotonic()
        + MAX_DISCOVERY_SECONDS
    )

    reader = _DiscoveryReader(root, deadline)

    languages = set()
    frameworks = set()
    package_managers = set()
    build_tools = set()
    test_frameworks = set()
    detected_files = set()

    for path in _iter_repository_files(
        root,
        deadline,
    ):
        _check_deadline(deadline)

        filename = path.name
        suffix = path.suffix.lower()

        relative_path = str(
            path.relative_to(root)
        )

        language = LANGUAGE_EXTENSIONS.get(suffix)

        if language:
            languages.add(language)

        manifest = MANIFEST_FILES.get(filename)

        if manifest:
            manifest_language, manager = manifest

            if manifest_language:
                languages.add(manifest_language)

            if manager:
                package_managers.add(manager)

            detected_files.add(relative_path)

        build_tool = BUILD_TOOL_FILES.get(filename)

        if build_tool:
            build_tools.add(build_tool)
            detected_files.add(relative_path)

        if filename.startswith("Dockerfile."):
            build_tools.add("Docker")
            detected_files.add(relative_path)

        test_framework = TEST_CONFIG_FILES.get(
            filename
        )

        if test_framework:
            test_frameworks.add(test_framework)
            detected_files.add(relative_path)

        is_requirements = (
            filename.startswith("requirements")
            and suffix in {".txt", ".in"}
        )

        if is_requirements:
            languages.add("Python")
            package_managers.add("pip")
            detected_files.add(relative_path)

            _detect_python_requirements(
                reader.read(path),
                frameworks,
                test_frameworks,
            )

        elif filename == "pyproject.toml":
            _detect_python_project(
                reader.read(path),
                frameworks,
                test_frameworks,
                package_managers,
                build_tools,
            )

        elif filename in {
            "package.json",
            "composer.json",
        }:
            _detect_json_manifest(
                reader.read(path),
                filename,
                frameworks,
                test_frameworks,
                package_managers,
            )

        elif filename in {
            "pom.xml",
            "build.gradle",
            "build.gradle.kts",
            "go.mod",
            "Cargo.toml",
            "Pipfile",
            "Gemfile",
        }:
            _detect_other_manifest(
                reader.read(path),
                filename,
                frameworks,
                test_frameworks,
            )

        elif suffix == ".py":
            _detect_python_imports(
                reader.read(path),
                frameworks,
                test_frameworks,
            )

        elif suffix == ".go":
            if filename.endswith("_test.go"):
                test_frameworks.add("Go testing")

        elif suffix == ".csproj":
            languages.add("C#")
            package_managers.add("NuGet")
            build_tools.add("MSBuild")
            detected_files.add(relative_path)

            content = reader.read(path)

            dependencies = re.findall(
                r'<PackageReference\s+Include="([^"]+)"',
                content,
                flags=re.IGNORECASE,
            )

            for dependency in dependencies:
                _detect_dependency(
                    dependency,
                    frameworks,
                    test_frameworks,
                )

    _check_deadline(deadline)

    return RepositoryProfile(
        languages=sorted(languages),
        frameworks=sorted(frameworks),
        package_managers=sorted(package_managers),
        build_tools=sorted(build_tools),
        test_frameworks=sorted(test_frameworks),
        detected_files=sorted(detected_files),
    )