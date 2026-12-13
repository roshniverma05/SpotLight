
"""Server-side LLM adapter for diagnosis and patch generation."""

import logging
import os
import time

import requests

from config.settings import settings  # noqa: F401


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
    """Read a positive integer setting from the environment."""

    try:
        value = int(os.getenv(name, str(default)))
        return value if value > 0 else default

    except (TypeError, ValueError):
        return default


def _require_api_key(name: str) -> str:
    """Validate provider credentials without exposing them."""

    api_key = os.getenv(name, "").strip()

    if not _usable_key(api_key):
        raise LLMConfigurationError(
            f"Configure {name} in the local .env file."
        )

    return api_key


def _log_token_usage(
    provider: str,
    model: str,
    stage: str,
    body: dict,
    response: requests.Response,
) -> None:
    """Record provider-reported token consumption."""

    usage = body.get("usage") or {}

    if provider == "ollama":
        input_tokens = body.get("prompt_eval_count")
        output_tokens = body.get("eval_count")

    elif provider == "anthropic":
        input_tokens = usage.get("input_tokens")
        output_tokens = usage.get("output_tokens")

    else:
        input_tokens = usage.get("prompt_tokens")
        output_tokens = usage.get("completion_tokens")

    total_tokens = usage.get("total_tokens")

    if (
        total_tokens is None
        and isinstance(input_tokens, int)
        and isinstance(output_tokens, int)
    ):
        total_tokens = input_tokens + output_tokens

    completion_details = (
        usage.get("completion_tokens_details") or {}
    )

    logger.info(
        "LLM token usage: stage=%s provider=%s model=%s "
        "input_tokens=%s output_tokens=%s total_tokens=%s "
        "reasoning_tokens=%s remaining_tokens=%s "
        "remaining_requests=%s",
        stage,
        provider,
        model,
        input_tokens,
        output_tokens,
        total_tokens,
        completion_details.get("reasoning_tokens"),
        response.headers.get(
            "x-ratelimit-remaining-tokens"
        ),
        response.headers.get(
            "x-ratelimit-remaining-requests"
        ),
    )


def call_model(
    system_prompt: str,
    user_prompt: str,
    *,
    max_tokens: int = 4000,
    stage: str = "unspecified",
) -> str:
    """Call the configured LLM provider and return its text response."""

    provider = os.getenv(
        "LLM_PROVIDER", "ollama"
    ).strip().lower()

    started = time.monotonic()

    model = ""
    request_timeout = (10, 120)

    if not isinstance(max_tokens, int) or max_tokens <= 0:
        raise LLMConfigurationError(
            "max_tokens must be a positive integer."
        )

    # -------------------------------------------------
    # OLLAMA - LOCAL INFERENCE
    # -------------------------------------------------

    if provider == "ollama":

        base_url = os.getenv(
            "OLLAMA_BASE_URL",
            "http://127.0.0.1:11434",
        ).strip().rstrip("/")

        model = os.getenv(
            "OLLAMA_MODEL",
            "mistral:latest",
        ).strip()

        if (
            not base_url.startswith(("http://", "https://"))
            or not model
        ):
            raise LLMConfigurationError(
                "Configure a valid OLLAMA_BASE_URL "
                "and OLLAMA_MODEL."
            )

        url = f"{base_url}/api/chat"

        headers = {
            "Content-Type": "application/json",
        }

        output_limit = min(max_tokens, 2000)

        payload = {
            "model": model,
            "messages": [
                {
                    "role": "system",
                    "content": system_prompt,
                },
                {
                    "role": "user",
                    "content": user_prompt,
                },
            ],
            "stream": False,
            "options": {
                "temperature": 0.1,
                "num_predict": output_limit,
            },
        }

        request_timeout = (
            _positive_int_env(
                "OLLAMA_CONNECT_TIMEOUT", 10
            ),
            _positive_int_env(
                "OLLAMA_READ_TIMEOUT", 120
            ),
        )

    # -------------------------------------------------
    # GROQ - GPT-OSS CLOUD INFERENCE
    # -------------------------------------------------

    elif provider == "groq":

        api_key = _require_api_key("GROQ_API_KEY")

        model = os.getenv(
            "GROQ_MODEL",
            "openai/gpt-oss-120b",
        ).strip()

        if model not in {
            "openai/gpt-oss-120b",
            "openai/gpt-oss-20b",
        }:
            raise LLMConfigurationError(
                "GROQ_MODEL must be a supported GPT-OSS model."
            )

        reasoning_effort = os.getenv(
            "GROQ_REASONING_EFFORT",
            "medium",
        ).strip().lower()

        if reasoning_effort not in {
            "low", "medium", "high"
        }:
            raise LLMConfigurationError(
                "GROQ_REASONING_EFFORT must be "
                "'low', 'medium', or 'high'."
            )

        url = (
            "https://api.groq.com/openai/v1/"
            "chat/completions"
        )

        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }

        configured_limit = _positive_int_env(
            "GROQ_MAX_COMPLETION_TOKENS",
            4096,
        )

        output_limit = min(
            max_tokens,
            configured_limit,
        )

        payload = {
            "model": model,
            "messages": [
                {
                    "role": "system",
                    "content": system_prompt,
                },
                {
                    "role": "user",
                    "content": user_prompt,
                },
            ],
            "reasoning_effort": reasoning_effort,
            "include_reasoning": False,
            "max_completion_tokens": output_limit,
            "stream": False,
        }

        request_timeout = (
            _positive_int_env(
                "GROQ_CONNECT_TIMEOUT", 10
            ),
            _positive_int_env(
                "GROQ_READ_TIMEOUT", 90
            ),
        )

    # -------------------------------------------------
    # DEEPSEEK
    # -------------------------------------------------

    elif provider == "deepseek":

        api_key = _require_api_key(
            "DEEPSEEK_API_KEY"
        )

        model = os.getenv(
            "DEEPSEEK_MODEL",
            "deepseek-chat",
        ).strip()

        url = "https://api.deepseek.com/chat/completions"

        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }

        output_limit = min(max_tokens, 4000)

        payload = {
            "model": model,
            "messages": [
                {
                    "role": "system",
                    "content": system_prompt,
                },
                {
                    "role": "user",
                    "content": user_prompt,
                },
            ],
            "temperature": 0.1,
            "max_tokens": output_limit,
            "stream": False,
        }

    # -------------------------------------------------
    # ANTHROPIC
    # -------------------------------------------------

    elif provider == "anthropic":

        api_key = _require_api_key(
            "ANTHROPIC_API_KEY"
        )

        model = os.getenv(
            "ANTHROPIC_MODEL",
            "claude-3-5-sonnet-20241022",
        ).strip()

        url = "https://api.anthropic.com/v1/messages"

        headers = {
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
            "Content-Type": "application/json",
        }

        output_limit = min(max_tokens, 4000)

        payload = {
            "model": model,
            "max_tokens": output_limit,
            "temperature": 0.1,
            "system": system_prompt,
            "messages": [
                {
                    "role": "user",
                    "content": user_prompt,
                }
            ],
        }

    else:
        raise LLMConfigurationError(
            "LLM_PROVIDER must be 'ollama', 'groq', "
            "'deepseek', or 'anthropic'."
        )

    # -------------------------------------------------
    # REQUEST EXECUTION
    # -------------------------------------------------

    logger.info(
        "LLM request started: stage=%s provider=%s "
        "model=%s system_chars=%d user_chars=%d "
        "output_limit=%d connect_timeout=%s "
        "read_timeout=%s",
        stage,
        provider,
        model,
        len(system_prompt),
        len(user_prompt),
        output_limit,
        request_timeout[0],
        request_timeout[1],
    )

    try:
        response = requests.post(
            url,
            headers=headers,
            json=payload,
            timeout=request_timeout,
            allow_redirects=False,
        )

        if 300 <= response.status_code < 400:
            raise LLMRequestError(
                "Unexpected redirect from LLM provider."
            )

        response.raise_for_status()

        body = response.json()

        if not isinstance(body, dict):
            raise LLMRequestError(
                "LLM provider returned an invalid response."
            )

        _log_token_usage(
            provider,
            model,
            stage,
            body,
            response,
        )

        # ---------------------------------------------
        # RESPONSE EXTRACTION
        # ---------------------------------------------

        if provider == "ollama":

            if body.get("done_reason") == "length":
                raise LLMRequestError(
                    "Ollama response exceeded the "
                    "output token budget."
                )

            content = body["message"]["content"]

        elif provider in {"groq", "deepseek"}:

            choice = body["choices"][0]

            finish_reason = choice.get("finish_reason")

            if finish_reason == "length":
                raise LLMRequestError(
                    f"LLM provider '{provider}' exceeded "
                    "the output token budget."
                )

            if finish_reason not in {None, "stop"}:
                raise LLMRequestError(
                    f"LLM provider '{provider}' did not "
                    "complete a normal text response."
                )

            content = choice["message"]["content"]

        else:

            if body.get("stop_reason") == "max_tokens":
                raise LLMRequestError(
                    "Anthropic response exceeded the "
                    "output token budget."
                )

            content = "\n".join(
                block.get("text", "")
                for block in body.get("content", [])
                if block.get("type") == "text"
            )

        if (
            not isinstance(content, str)
            or not content.strip()
        ):
            raise LLMRequestError(
                f"LLM provider '{provider}' returned "
                "an empty response."
            )

        elapsed = time.monotonic() - started

        logger.info(
            "LLM request completed: stage=%s "
            "provider=%s model=%s elapsed_seconds=%.2f "
            "response_chars=%d",
            stage,
            provider,
            model,
            elapsed,
            len(content),
        )

        return content.strip()

    # -------------------------------------------------
    # ERROR HANDLING
    # -------------------------------------------------

    except LLMRequestError:
        raise

    except requests.Timeout:

        elapsed = time.monotonic() - started

        logger.error(
            "LLM request timed out: stage=%s "
            "provider=%s model=%s elapsed_seconds=%.2f",
            stage,
            provider,
            model,
            elapsed,
        )

        raise LLMRequestError(
            f"LLM request timed out during '{stage}' "
            f"using provider '{provider}' after "
            f"approximately {elapsed:.1f} seconds."
        ) from None

    except requests.ConnectionError:

        logger.error(
            "LLM connection failed: stage=%s provider=%s",
            stage,
            provider,
        )

        raise LLMRequestError(
            f"Could not connect to LLM provider "
            f"'{provider}'. Check service availability."
        ) from None

    except requests.HTTPError as exc:

        status_code = (
            exc.response.status_code
            if exc.response is not None
            else "unknown"
        )

        logger.error(
            "LLM HTTP error: stage=%s provider=%s "
            "status_code=%s",
            stage,
            provider,
            status_code,
        )

        if status_code == 429:

            retry_after = exc.response.headers.get(
                "Retry-After"
            )

            retry_message = (
                f" Retry-After: {retry_after}."
                if retry_after
                else ""
            )

            raise LLMRequestError(
                f"LLM provider '{provider}' rate limit "
                f"or quota exceeded.{retry_message}"
            ) from None

        if status_code in {401, 403}:
            raise LLMRequestError(
                f"Authentication or access denied by "
                f"LLM provider '{provider}'."
            ) from None

        if status_code == 404:
            raise LLMRequestError(
                f"Model or endpoint unavailable for "
                f"LLM provider '{provider}'."
            ) from None

        if status_code == 413:
            raise LLMRequestError(
                "LLM request exceeds the provider's "
                "accepted request size."
            ) from None

        raise LLMRequestError(
            f"LLM provider '{provider}' returned "
            f"HTTP {status_code}."
        ) from None

    except requests.RequestException as exc:

        logger.error(
            "LLM request failed: stage=%s provider=%s "
            "error_type=%s",
            stage,
            provider,
            type(exc).__name__,
        )

        raise LLMRequestError(
            f"LLM request failed using provider "
            f"'{provider}' ({type(exc).__name__})."
        ) from None

    except (
        ValueError,
        KeyError,
        IndexError,
        TypeError,
        AttributeError,
    ):

        logger.error(
            "Invalid LLM response: stage=%s provider=%s",
            stage,
            provider,
        )

        raise LLMRequestError(
            "LLM provider returned an invalid response."
        ) from None
