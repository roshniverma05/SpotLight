
"""Execute repository verification inside constrained Docker containers."""

import os
import time
from pathlib import Path
from typing import Any

import docker
from docker.errors import DockerException, ImageNotFound

PYTHON_IMAGE = os.getenv("SANDBOX_PYTHON_IMAGE", "autopatch-python-sandbox:1.0")
NODE_IMAGE = os.getenv("SANDBOX_NODE_IMAGE", "node:22-slim")
GO_IMAGE = os.getenv("SANDBOX_GO_IMAGE", "golang:1.23")
RUST_IMAGE = os.getenv("SANDBOX_RUST_IMAGE", "rust:1.82-slim")
JAVA_IMAGE = os.getenv("SANDBOX_JAVA_IMAGE", "maven:3.9-eclipse-temurin-21")
GRADLE_IMAGE = os.getenv("SANDBOX_GRADLE_IMAGE", "gradle:8-jdk21")

try:
    DEFAULT_TIMEOUT = max(30, min(int(os.getenv("SANDBOX_TIMEOUT_SECONDS", "180")), 600))
except ValueError:
    DEFAULT_TIMEOUT = 180

MAX_LOG_CHARS = 12000
IGNORED_PARTS = {
    ".git", "node_modules", ".venv", "venv", "env",
    "target", "build", "dist", ".next", "__pycache__",
    ".pytest_cache", ".mypy_cache", ".ruff_cache", "coverage",
}


def _iter_files(root: Path):
    """Walk a repository without descending into ignored directories."""
    for current, directories, filenames in os.walk(root, followlinks=False):
        directories[:] = [
            name for name in directories
            if name.lower() not in IGNORED_PARTS
            and not (Path(current) / name).is_symlink()
        ]
        for name in filenames:
            path = Path(current) / name
            if not path.is_symlink():
                yield path


def _contains_test_files(root: Path, suffixes: tuple[str, ...]) -> bool:
    for path in _iter_files(root):
        if path.suffix.lower() not in suffixes:
            continue

        name = path.name.lower()
        if (
            name.startswith("test_")
            or ".test." in name
            or ".spec." in name
            or name.endswith("_test.py")
            or path.parent.name.lower() in {"tests", "test"}
        ):
            return True

    return False


def _verification_plans(root: Path) -> list[tuple[str, str, str]]:
    """Build isolated verification plans for recognized repository stacks."""
    plans: list[tuple[str, str, str]] = []
    files = list(_iter_files(root))
    names = {path.name for path in files}

    has_python = (
        any(path.suffix.lower() == ".py" for path in files)
        or "pyproject.toml" in names
        or any(name.startswith("requirements") and name.endswith(".txt") for name in names)
    )

    if has_python:
        has_tests = _contains_test_files(root, (".py",))
        if has_tests:
            command = "python -m compileall -q . && pytest -q"
            label = "Python compileall + pytest"
        else:
            command = (
                "python -m compileall -q . && "
                "echo PYTHON_SYNTAX_ONLY_NO_TESTS_DETECTED"
            )
            label = "Python syntax compilation (no tests detected)"
        plans.append((PYTHON_IMAGE, command, label))

    if "package.json" in names:
        has_js_tests = _contains_test_files(
            root, (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
        )
        command = (
            "find . -type f \\( -name '*.js' -o -name '*.mjs' -o -name '*.cjs' \\) "
            "-not -path './.git/*' -not -path './node_modules/*' -print0 | "
            "xargs -0 -r -n1 node --check && "
            "echo JS_SYNTAX_CHECK_COMPLETED"
        )
        plans.append((
            NODE_IMAGE,
            command,
            "JavaScript syntax check" + (
                " (package tests still require dependencies and a test command)" if has_js_tests
                else " (no test files detected)"
            ),
        ))

    if "go.mod" in names:
        plans.append((
            GO_IMAGE,
            "go test ./...",
            "Go tests (network disabled; dependencies must be cached)",
        ))

    if "Cargo.toml" in names:
        plans.append((
            RUST_IMAGE,
            "cargo test --locked --offline",
            "Rust tests (offline; dependencies must be cached)",
        ))

    if "pom.xml" in names:
        plans.append((JAVA_IMAGE, "mvn -o test", "Maven tests (offline)"))

    if names.intersection({"build.gradle", "build.gradle.kts"}):
        plans.append((GRADLE_IMAGE, "gradle --offline test", "Gradle tests (offline)"))

    return plans


def _run_one_plan(
    root: Path,
    image: str,
    command: str,
    plan: str,
    timeout: int,
) -> dict[str, Any]:
    client = None
    container = None
    logs = ""

    try:
        client = docker.from_env()

        if image == PYTHON_IMAGE:
            try:
                client.images.get(image)
            except ImageNotFound:
                dockerfile_dir = Path(__file__).resolve().parent / "images" / "python"
                client.images.build(path=str(dockerfile_dir), tag=image, rm=True)

        container = client.containers.run(
            image=image,
            command=["sh", "-lc", command],
            detach=True,
            working_dir="/workspace",
            volumes={str(root): {"bind": "/workspace", "mode": "rw"}},
            network_disabled=True,
            read_only=True,
            cap_drop=["ALL"],
            security_opt=["no-new-privileges:true"],
            mem_limit="1g",
            nano_cpus=1_000_000_000,
            pids_limit=128,
            tmpfs={"/tmp": "rw,noexec,nosuid,size=128m"},
            environment={
                "HOME": "/tmp",
                "CI": "1",
                "PYTHONDONTWRITEBYTECODE": "1",
            },
            labels={
                "app": "autonomous-devsecops",
                "purpose": "repository-verification",
            },
        )

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            container.reload()
            if container.status == "exited":
                break
            time.sleep(0.5)
        else:
            container.kill()
            logs = container.logs(
                stdout=True, stderr=True, tail=300
            ).decode("utf-8", errors="replace")[-MAX_LOG_CHARS:]
            return {
                "status": "failed",
                "exit_code": None,
                "summary": f"Verification exceeded {timeout} seconds.",
                "logs": logs,
                "plan": plan,
            }

        result = container.wait()
        exit_code = int(result.get("StatusCode", 1))
        logs = container.logs(
            stdout=True, stderr=True, tail=300
        ).decode("utf-8", errors="replace")[-MAX_LOG_CHARS:]

        if exit_code == 0 and "PYTHON_SYNTAX_ONLY_NO_TESTS_DETECTED" in logs:
            return {
                "status": "inconclusive",
                "exit_code": 0,
                "summary": "Python syntax compilation passed, but no Python tests were detected or executed.",
                "logs": logs,
                "plan": plan,
            }

        if exit_code == 0 and "JS_SYNTAX_CHECK_COMPLETED" in logs:
            return {
                "status": "inconclusive",
                "exit_code": 0,
                "summary": "JavaScript syntax checks completed; package tests were not executed.",
                "logs": logs,
                "plan": plan,
            }

        if exit_code == 0:
            return {
                "status": "passed",
                "exit_code": 0,
                "summary": f"Verification command completed: {plan}.",
                "logs": logs,
                "plan": plan,
            }

        missing_dependency_signals = (
            "ModuleNotFoundError: No module named",
            "No module named '",
            "Could not resolve dependencies",
            "Could not resolve all files",
            "no matching package found",
            "no required module provides package",
            "missing go.sum entry",
            "failed to download",
            "failed to lookup module",
            "unable to access",
            "no such host",
            "no cached version",
        )

        if any(signal.lower() in logs.lower() for signal in missing_dependency_signals):
            return {
                "status": "inconclusive",
                "exit_code": exit_code,
                "summary": f"Verification could not complete because dependencies may be unavailable: {plan}.",
                "logs": logs,
                "plan": plan,
            }

        return {
            "status": "failed",
            "exit_code": exit_code,
            "summary": f"Verification failed: {plan}.",
            "logs": logs,
            "plan": plan,
        }

    except DockerException:
        return {
            "status": "unavailable",
            "exit_code": None,
            "summary": "Docker verification is unavailable. Start Docker Desktop; repository tests were not run.",
            "logs": logs,
            "plan": plan,
        }
    except Exception as exc:
        return {
            "status": "unavailable",
            "exit_code": None,
            "summary": f"Sandbox verification could not start ({type(exc).__name__}).",
            "logs": logs,
            "plan": plan,
        }
    finally:
        if container is not None:
            try:
                container.remove(force=True)
            except DockerException:
                pass
        if client is not None:
            try:
                client.close()
            except Exception:
                pass


def run_sandbox_verification(
    candidate_path: str | Path,
    *,
    timeout_seconds: int | None = None,
) -> dict[str, Any]:
    """Run available checks; incomplete verification is never called a pass."""
    root = Path(candidate_path).resolve()

    if not root.is_dir():
        return {
            "status": "inconclusive",
            "exit_code": None,
            "summary": "Candidate workspace is unavailable.",
            "logs": "",
            "plans": [],
        }

    plans = _verification_plans(root)
    if not plans:
        return {
            "status": "inconclusive",
            "exit_code": None,
            "summary": "No supported verification plan was detected.",
            "logs": "",
            "plans": [],
        }

    timeout = max(1, min(timeout_seconds or DEFAULT_TIMEOUT, 600))
    started = time.monotonic()
    results: list[dict[str, Any]] = []

    for image, command, label in plans:
        remaining = timeout - int(time.monotonic() - started)
        if remaining <= 0:
            results.append({
                "status": "failed",
                "exit_code": None,
                "summary": "Overall verification timeout exceeded.",
                "logs": "",
                "plan": label,
            })
            break

        result = _run_one_plan(root, image, command, label, remaining)
        results.append(result)

        if result["status"] == "unavailable":
            break

    statuses = [result["status"] for result in results]
    if "failed" in statuses:
        overall = "failed"
    elif "unavailable" in statuses:
        overall = "unavailable"
    elif "inconclusive" in statuses:
        overall = "inconclusive"
    else:
        overall = "passed"

    return {
        "status": overall,
        "exit_code": 0 if overall == "passed" else None,
        "summary": "; ".join(result["summary"] for result in results),
        "logs": "\n\n".join(
            f"[{result.get('plan', 'check')}]\n{result.get('logs', '')}"
            for result in results
        )[-MAX_LOG_CHARS:],
        "plans": [result.get("plan") for result in results],
        "checks": results,
    }
