
"""Server-side LLM adapter for diagnosis and patch generation."""

import logging
import os
import time

import requests
from dotenv import load_dotenv

from config.settings import settings  # noqa: F401

load_dotenv()

logger = logging.getLogger(__name__)


class LLMConfigurationError(RuntimeError):
    """The selected LLM provider is not configured."""


class LLMRequestError(RuntimeError):
    """The provider request failed."""


def _usable_key(value: str) -> bool:
    if len(value) < 10:
        return False

    lowered = value.lower()
    return not any(
        marker in lowered
        for marker in (
            "your_",
            "change_me",
            "replace_me",
            "api_key_here",
        )
    )


def _positive_int_env(name: str, default: int) -> int:
    """Read a positive integer timeout from the environment."""
    try:
        value = int(os.getenv(name, str(default)))
        return value if value > 0 else default
    except (TypeError, ValueError):
        return default


def call_model(
    system_prompt: str,
    user_prompt: str,
    *,
    max_tokens: int = 4000,
) -> str:
    provider = os.getenv("LLM_PROVIDER", "ollama").strip().lower()
    started = time.monotonic()

    if provider == "ollama":
        base_url = os.getenv(
            "OLLAMA_BASE_URL",
            "http://127.0.0.1:11434",
        ).strip().rstrip("/")
        model = os.getenv("OLLAMA_MODEL", "mistral:latest").strip()

        if (
            not base_url.startswith(("http://", "https://"))
            or not model
        ):
            raise LLMConfigurationError(
                "Configure a valid OLLAMA_BASE_URL and OLLAMA_MODEL."
            )

        url = f"{base_url}/api/chat"
        headers = {"Content-Type": "application/json"}
        payload = {
            "model": model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "stream": False,
            "options": {
                "temperature": 0.1,
                "num_predict": max(1, min(max_tokens, 2000)),
            },
        }

        connect_timeout = _positive_int_env(
            "OLLAMA_CONNECT_TIMEOUT",
            10,
        )
        read_timeout = _positive_int_env(
            "OLLAMA_READ_TIMEOUT",
            120,
        )
        timeout = (connect_timeout, read_timeout)

    elif provider == "deepseek":
        api_key = os.getenv("DEEPSEEK_API_KEY", "").strip()

        if not _usable_key(api_key):
            raise LLMConfigurationError(
                "Configure DEEPSEEK_API_KEY in the local .env file."
            )

        url = "https://api.deepseek.com/chat/completions"
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }
        payload = {
            "model": os.getenv("DEEPSEEK_MODEL", "deepseek-chat"),
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "temperature": 0.1,
            "max_tokens": max(1, min(max_tokens, 4000)),
            "stream": False,
        }
        timeout = (10, 120)

    elif provider == "anthropic":
        api_key = os.getenv("ANTHROPIC_API_KEY", "").strip()

        if not _usable_key(api_key):
            raise LLMConfigurationError(
                "Configure ANTHROPIC_API_KEY in the local .env file."
            )

        url = "https://api.anthropic.com/v1/messages"
        headers = {
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
            "Content-Type": "application/json",
        }
        payload = {
            "model": os.getenv(
                "ANTHROPIC_MODEL",
                "claude-3-5-sonnet-20241022",
            ),
            "max_tokens": max(1, min(max_tokens, 4000)),
            "temperature": 0.1,
            "system": system_prompt,
            "messages": [
                {"role": "user", "content": user_prompt}
            ],
        }
        timeout = (10, 120)

    else:
        raise LLMConfigurationError(
            "LLM_PROVIDER must be 'ollama', 'deepseek', or 'anthropic'."
        )

    # Log timing and prompt sizes, never prompt contents or credentials.
    logger.info(
        "LLM request started: provider=%s model=%s "
        "system_chars=%d user_chars=%d output_limit=%d",
        provider,
        model if provider == "ollama" else payload.get("model", ""),
        len(system_prompt),
        len(user_prompt),
        payload.get("options", {}).get(
            "num_predict",
            payload.get("max_tokens", max_tokens),
        ),
    )

    try:
        response = requests.post(
            url,
            headers=headers,
            json=payload,
            timeout=timeout,
        )

        response.raise_for_status()
        body = response.json()

        if provider == "ollama":
            content = body["message"]["content"]
        elif provider == "deepseek":
            content = body["choices"][0]["message"]["content"]
        else:
            content = "\n".join(
                block.get("text", "")
                for block in body.get("content", [])
                if block.get("type") == "text"
            )

        if not isinstance(content, str) or not content.strip():
            raise LLMRequestError(
                f"LLM provider '{provider}' returned an empty response."
            )

        elapsed = time.monotonic() - started
        logger.info(
            "LLM request completed: provider=%s elapsed_seconds=%.2f "
            "response_chars=%d",
            provider,
            elapsed,
            len(content),
        )

        return content.strip()

    except LLMRequestError:
        raise

    except requests.Timeout:
        elapsed = time.monotonic() - started
        logger.error(
            "LLM request timed out: provider=%s elapsed_seconds=%.2f",
            provider,
            elapsed,
        )
        raise LLMRequestError(
            f"LLM request timed out using provider '{provider}' "
            f"after approximately {elapsed:.1f} seconds."
        ) from None

    except requests.ConnectionError:
        raise LLMRequestError(
            f"Could not connect to LLM provider '{provider}'. "
            "Check the service URL and availability."
        ) from None

    except requests.HTTPError as exc:
        status_code = (
            exc.response.status_code
            if exc.response is not None
            else "unknown"
        )
        raise LLMRequestError(
            f"LLM provider '{provider}' returned HTTP {status_code}."
        ) from None

    except requests.RequestException as exc:
        raise LLMRequestError(
            f"LLM request failed using provider '{provider}' "
            f"({type(exc).__name__})."
        ) from None

    except (ValueError, KeyError, IndexError, TypeError):
        raise LLMRequestError(
            "LLM provider returned an invalid response."
        ) from None
