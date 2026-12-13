from datetime import datetime, timedelta, timezone

import requests
from sqlalchemy.orm import Session

from config.settings import settings
from src.github.encryption import decrypt_token, encrypt_token
from src.models.github_authorization import GitHubAuthorization


GITHUB_TOKEN_URL = "https://github.com/login/oauth/access_token"


class GitHubTokenRefreshError(Exception):
    """Raised when a GitHub access token cannot be refreshed."""


def refresh_github_access_token(
    db: Session,
    authorization: GitHubAuthorization,
) -> str:

    if not authorization.refresh_token_encrypted:
        raise GitHubTokenRefreshError(
            "GitHub refresh token is unavailable. "
            "Authorization must be renewed."
        )

    try:
        refresh_token = decrypt_token(
            authorization.refresh_token_encrypted
        )

        response = requests.post(
            GITHUB_TOKEN_URL,
            params={
                "client_id": settings.GITHUB_CLIENT_ID,
                "client_secret": settings.GITHUB_CLIENT_SECRET,
                "grant_type": "refresh_token",
                "refresh_token": refresh_token,
            },
            headers={"Accept": "application/json"},
            timeout=(5, 15),
        )

        data = response.json()

    except requests.Timeout:
        raise GitHubTokenRefreshError(
            "GitHub token refresh timed out."
        ) from None

    except requests.RequestException:
        raise GitHubTokenRefreshError(
            "Could not connect to GitHub."
        ) from None

    except ValueError:
        raise GitHubTokenRefreshError(
            "GitHub returned an invalid response."
        ) from None

    if not isinstance(data, dict):
        raise GitHubTokenRefreshError(
            "Invalid GitHub token response."
        )

    if not response.ok or not data.get("access_token"):
        raise GitHubTokenRefreshError(
            f"{data.get('error', 'unknown_error')}: "
            f"{data.get('error_description', 'Token refresh failed.')}"
        )

    try:
        now = datetime.now(timezone.utc)

        authorization.access_token_encrypted = encrypt_token(
            data["access_token"]
        )

        new_refresh_token = data.get("refresh_token")

        if new_refresh_token:
            authorization.refresh_token_encrypted = encrypt_token(
                new_refresh_token
            )

        expires_in = data.get("expires_in")
        if expires_in is not None:
            authorization.access_token_expires_at = (
                now + timedelta(seconds=int(expires_in))
            )

        refresh_expires_in = data.get(
            "refresh_token_expires_in"
        )

        if refresh_expires_in is not None:
            authorization.refresh_token_expires_at = (
                now + timedelta(seconds=int(refresh_expires_in))
            )

        authorization.updated_at = now

        db.commit()
        db.refresh(authorization)

        return data["access_token"]

    except Exception:
        db.rollback()
        raise GitHubTokenRefreshError(
            "Could not save refreshed GitHub authorization."
        ) from None


def get_stored_access_token(
    authorization: GitHubAuthorization,
) -> str:
    return decrypt_token(
        authorization.access_token_encrypted
    )