"""Server-controlled authorization for repository context transfer."""

import hashlib
import hmac
import json
import secrets
import threading
import time

from dataclasses import dataclass
from typing import Any

from src.agents.request_manager import (
    CloudAuthorization,
    context_fingerprint,
)

from src.intelligence.context import RepositoryContext
from src.models.repository import RepositoryWorkspace


AUTHORIZATION_TTL = 900
MAX_PENDING_CHALLENGES = 256

PROVIDER = "groq"
MODEL = "openai/gpt-oss-120b"

PURPOSES = (
    "repository_diagnosis",
    "patch_generation",
)


class CloudAuthorizationError(ValueError):
    """Cloud transfer authorization was rejected."""


@dataclass(frozen=True)
class PendingAuthorization:

    challenge_id: str
    user_id: str

    workspace_id: str
    repository_identity: str
    source_commit: str

    issue_id: str
    context_sha256: str

    issued_at: float
    expires_at: float


_pending: dict[str, PendingAuthorization] = {}

_lock = threading.RLock()


def _repository_identity(
    workspace: RepositoryWorkspace,
) -> str:
    """Create a deterministic repository identity."""

    serialized = json.dumps(
        workspace.repository.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
    )

    return hashlib.sha256(
        serialized.encode("utf-8")
    ).hexdigest()


def _purge_expired(now: float) -> None:
    """Remove expired challenges while holding the lock."""

    expired = [
        challenge_id
        for challenge_id, challenge in _pending.items()
        if challenge.expires_at <= now
    ]

    for challenge_id in expired:
        _pending.pop(challenge_id, None)


def issue_cloud_challenge(
    *,
    user_id: str,
    workspace: RepositoryWorkspace,
    context: RepositoryContext,
) -> dict[str, Any]:
    """Prepare an authorization preview without calling the cloud."""

    if not str(user_id).strip():
        raise CloudAuthorizationError(
            "Authenticated user identity is required."
        )

    if not context.primary_context_available:
        raise CloudAuthorizationError(
            "Primary repository context is unavailable."
        )

    if not context.snippets:
        raise CloudAuthorizationError(
            "Repository context is empty."
        )

    now = time.time()

    challenge = PendingAuthorization(
        challenge_id=secrets.token_urlsafe(32),
        user_id=str(user_id),
        workspace_id=str(workspace.workspace_id),
        repository_identity=_repository_identity(workspace),
        source_commit=workspace.commit_sha,
        issue_id=context.issue_id,
        context_sha256=context_fingerprint(context),
        issued_at=now,
        expires_at=now + AUTHORIZATION_TTL,
    )

    with _lock:

        _purge_expired(now)

        if len(_pending) >= MAX_PENDING_CHALLENGES:
            raise CloudAuthorizationError(
                "Too many pending authorization requests."
            )

        _pending[challenge.challenge_id] = challenge

    return {
        "challenge_id": challenge.challenge_id,
        "workspace_id": challenge.workspace_id,
        "repository": workspace.repository.model_dump(
            mode="json"
        ),
        "source_commit": challenge.source_commit,
        "issue_id": challenge.issue_id,
        "context_sha256": challenge.context_sha256,
        "provider": PROVIDER,
        "model": MODEL,
        "purposes": list(PURPOSES),
        "expires_at": challenge.expires_at,
        "total_characters": context.total_characters,
        "files": [
            {
                "file_path": snippet.file_path,
                "line_start": snippet.line_start,
                "line_end": snippet.line_end,
                "relationship": snippet.relationship,
                "source_sha256": snippet.source_sha256,
                "truncated": snippet.truncated,
            }
            for snippet in context.snippets
        ],
        "warnings": [
            "Repository source excerpts will be transmitted "
            "to an external AI provider after approval.",
            "Automated secret filtering cannot guarantee "
            "that every sensitive value has been detected.",
            "Only diagnosis and patch generation are authorized.",
        ],
    }


def consume_cloud_challenge(
    *,
    challenge_id: str,
    user_id: str,
    workspace: RepositoryWorkspace,
    context: RepositoryContext,
    approved: bool,
) -> CloudAuthorization:
    """Validate and consume an authenticated approval."""

    if approved is not True:
        raise CloudAuthorizationError(
            "Explicit cloud transfer approval is required."
        )

    if not isinstance(challenge_id, str):
        raise CloudAuthorizationError(
            "Invalid authorization challenge."
        )

    if not challenge_id or len(challenge_id) > 128:
        raise CloudAuthorizationError(
            "Invalid authorization challenge."
        )

    if not context.primary_context_available:
        raise CloudAuthorizationError(
            "Primary repository context is unavailable."
        )

    fingerprint = context_fingerprint(context)

    with _lock:

        now = time.time()

        _purge_expired(now)

        challenge = _pending.get(challenge_id)

        if challenge is None:
            raise CloudAuthorizationError(
                "Authorization challenge is invalid, "
                "expired or already consumed."
            )

        if challenge.user_id != str(user_id):
            raise CloudAuthorizationError(
                "Authorization challenge is invalid."
            )

        if challenge.workspace_id != str(
            workspace.workspace_id
        ):
            raise CloudAuthorizationError(
                "Repository workspace has changed."
            )

        if challenge.repository_identity != (
            _repository_identity(workspace)
        ):
            raise CloudAuthorizationError(
                "Repository identity has changed."
            )

        if challenge.source_commit != workspace.commit_sha:
            raise CloudAuthorizationError(
                "Repository source commit has changed."
            )

        if challenge.issue_id != context.issue_id:
            raise CloudAuthorizationError(
                "Selected issue has changed."
            )

        if not hmac.compare_digest(
            challenge.context_sha256,
            fingerprint,
        ):
            raise CloudAuthorizationError(
                "Repository context has changed. "
                "New authorization is required."
            )

        authorization = CloudAuthorization(
            issue_id=challenge.issue_id,
            context_sha256=challenge.context_sha256,
            provider=PROVIDER,
            model=MODEL,
            authorized=True,
            issued_at=now,
            expires_at=challenge.expires_at,
        )

        # Consume atomically to prevent concurrent replay.
        _pending.pop(challenge_id)

        return authorization


def revoke_cloud_challenge(
    *,
    challenge_id: str,
    user_id: str,
) -> bool:
    """Allow a user to cancel their pending approval."""

    with _lock:

        _purge_expired(time.time())

        challenge = _pending.get(challenge_id)

        if challenge is None:
            return False

        if challenge.user_id != str(user_id):
            return False

        _pending.pop(challenge_id)

        return True