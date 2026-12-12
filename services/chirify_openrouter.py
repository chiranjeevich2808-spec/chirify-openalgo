"""Regional OpenRouter configuration builder for Chirify / OpenAlgo `/agent`.

Implements OpenRouter's November 2026 regional data-residency routing and
workspace API-key isolation rules on top of :mod:`services.agent.providers`:

- ``EU`` residency -> ``api_base="https://eu.openrouter.ai/api/v1"``
  (rejects keys prefixed or tagged for ``US`` workspace).
- ``US`` residency -> ``api_base="https://us.openrouter.ai/api/v1"``
  (rejects keys prefixed or tagged for ``EU`` workspace).
- ``IN`` / ``GLOBAL`` residency -> ``api_base="https://openrouter.ai/api/v1"``
  (rejects workspace-locked ``EU`` or ``US`` keys).

Builds kwargs directly via :func:`services.agent.providers.litellm_kwargs` with
``provider_kind="openai_compatible"``, ensuring ``api_base`` (never ``base_url``)
and ``extra_headers={"HTTP-Referer": "https://chirify.io", "X-Title": "Chirify"}``
are emitted consistently.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from types import MappingProxyType
from typing import Any

from services.agent.providers import litellm_kwargs

OPENROUTER_ENDPOINTS: Mapping[str, str] = MappingProxyType(
    {
        "EU": "https://eu.openrouter.ai/api/v1",
        "US": "https://us.openrouter.ai/api/v1",
        "IN": "https://openrouter.ai/api/v1",
        "GLOBAL": "https://openrouter.ai/api/v1",
    }
)

DEFAULT_CHIRIFY_HEADERS: Mapping[str, str] = MappingProxyType(
    {
        "HTTP-Referer": "https://chirify.io",
        "X-Title": "Chirify",
    }
)

# Recognises OpenRouter regional key prefixes / tags such as:
#   sk-or-eu-..., sk-or-v1-eu-..., or-eu-..., eu_sk-or-...
#   sk-or-us-..., sk-or-v1-us-..., or-us-..., us_sk-or-...
_EU_KEY_RE = re.compile(r"^(?:sk-or-(?:v\d+-)?eu-|or-eu-|eu[_:-])", re.IGNORECASE)
_US_KEY_RE = re.compile(r"^(?:sk-or-(?:v\d+-)?us-|or-us-|us[_:-])", re.IGNORECASE)


class OpenRouterConfigError(ValueError):
    """Raised when residency or model configuration is invalid."""


class OpenRouterKeyRegionMismatchError(OpenRouterConfigError):
    """Raised when an OpenRouter API key's workspace region conflicts with tenant residency."""


def detect_key_workspace(api_key: str, explicit_workspace: str | None = None) -> str | None:
    """Detect whether an OpenRouter API key is scoped to the ``EU`` or ``US`` workspace.

    Args:
        api_key: Raw OpenRouter API key string.
        explicit_workspace: Optional explicit workspace tag stored alongside secret metadata.

    Returns:
        ``"EU"``, ``"US"``, ``"GLOBAL"``, or ``None`` when the key carries no
        region-pinning prefix/tag.
    """
    if explicit_workspace and explicit_workspace.strip():
        tag = explicit_workspace.strip().upper()
        if tag in {"EU", "US", "GLOBAL", "IN"}:
            return "GLOBAL" if tag == "IN" else tag
        raise OpenRouterConfigError(f"Unsupported OpenRouter key workspace tag: {explicit_workspace!r}")

    cleaned = (api_key or "").strip()
    if _EU_KEY_RE.match(cleaned):
        return "EU"
    if _US_KEY_RE.match(cleaned):
        return "US"
    return None


def resolve_openrouter_endpoint(residency: str) -> str:
    """Return the canonical ``api_base`` URL for a tenant data-residency region."""
    region = (residency or "").strip().upper()
    endpoint = OPENROUTER_ENDPOINTS.get(region)
    if endpoint is None:
        accepted = ", ".join(OPENROUTER_ENDPOINTS)
        raise OpenRouterConfigError(
            f"Unsupported data residency {residency!r}. Expected one of: {accepted}"
        )
    return endpoint


def validate_openrouter_key_isolation(
    api_key: str,
    residency: str,
    *,
    key_workspace: str | None = None,
) -> None:
    """Enforce OpenRouter Nov 2026 regional workspace key isolation.

    - ``EU`` residency rejects ``US``-scoped keys.
    - ``US`` residency rejects ``EU``-scoped keys.
    - ``IN`` / ``GLOBAL`` residency rejects region-locked ``EU`` or ``US`` keys.
    """
    cleaned_key = (api_key or "").strip()
    if not cleaned_key:
        raise OpenRouterConfigError("OpenRouter API key is required.")

    normalized_residency = (residency or "").strip().upper()
    resolve_openrouter_endpoint(normalized_residency)

    detected_ws = detect_key_workspace(cleaned_key, explicit_workspace=key_workspace)
    if detected_ws == "US" and normalized_residency != "US":
        raise OpenRouterKeyRegionMismatchError(
            f"OpenRouter key belongs to the US workspace and cannot be used for "
            f"{normalized_residency} residency endpoint ({OPENROUTER_ENDPOINTS[normalized_residency]})."
        )
    if detected_ws == "EU" and normalized_residency != "EU":
        raise OpenRouterKeyRegionMismatchError(
            f"OpenRouter key belongs to the EU workspace and cannot be used for "
            f"{normalized_residency} residency endpoint ({OPENROUTER_ENDPOINTS[normalized_residency]})."
        )


def build_openrouter_config(
    model_name: str,
    api_key: str,
    *,
    residency: str = "GLOBAL",
    key_workspace: str | None = None,
    extra_headers: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Build LiteLLM-ready OpenRouter kwargs compatible with :mod:`services.agent.providers`.

    Args:
        model_name: OpenRouter model identifier (e.g. ``"anthropic/claude-sonnet-4"``).
        api_key: Decrypted OpenRouter API key.
        residency: Tenant data residency (``"EU"``, ``"US"``, ``"IN"``, or ``"GLOBAL"``).
        key_workspace: Optional explicit workspace tag for the key (``"EU"`` / ``"US"``).
        extra_headers: Optional additional headers merged over Chirify attribution headers.

    Returns:
        Dictionary carrying ``provider_kind="openai_compatible"``, ``id``, ``api_key``,
        ``api_base`` (never ``base_url``), ``extra_headers``, and sampling defaults
        from :func:`services.agent.providers.litellm_kwargs`.
    """
    normalized_residency = (residency or "GLOBAL").strip().upper()
    api_base = resolve_openrouter_endpoint(normalized_residency)
    validate_openrouter_key_isolation(api_key, normalized_residency, key_workspace=key_workspace)

    provider_row = {
        "provider_kind": "openai_compatible",
        "model_name": (model_name or "").strip(),
        "base_url": api_base,
    }
    kwargs = litellm_kwargs(provider_row, api_key=api_key)
    # Guarantee base_url is never present (LiteLLM ignores base_url on non-proxy class)
    kwargs.pop("base_url", None)

    headers = dict(DEFAULT_CHIRIFY_HEADERS)
    if extra_headers:
        headers.update({str(k): str(v) for k, v in extra_headers.items()})

    kwargs["provider_kind"] = "openai_compatible"
    kwargs["extra_headers"] = headers
    return kwargs


EMBEDDED_OPENROUTER_MODELS: tuple[dict[str, Any], ...] = (
    {
        "model_name": "anthropic/claude-sonnet-4",
        "display_name": "Claude Sonnet 4 (Chirify OpenRouter)",
        "supports_reasoning": True,
        "default_reasoning_effort": "low",
        "supports_vision": True,
    },
    {
        "model_name": "openai/gpt-4.1-mini",
        "display_name": "GPT-4.1 Mini (Chirify OpenRouter)",
        "supports_reasoning": False,
        "default_reasoning_effort": "off",
        "supports_vision": True,
    },
    {
        "model_name": "google/gemini-2.5-flash",
        "display_name": "Gemini 2.5 Flash (Chirify OpenRouter)",
        "supports_reasoning": True,
        "default_reasoning_effort": "low",
        "supports_vision": True,
    },
)

SETTING_OR_RESIDENCY = "chirify_openrouter_residency"
SETTING_OR_BASE_URL = "chirify_openrouter_base_url"
SETTING_OR_LIMIT_USD = "chirify_openrouter_limit_usd"
SETTING_OR_USAGE_USD = "chirify_openrouter_usage_usd"
SETTING_OR_REMAINING_USD = "chirify_openrouter_remaining_usd"
SETTING_OR_DISABLED = "chirify_openrouter_disabled"


def seed_embedded_openrouter_provider(
    *,
    api_key: str | None = None,
    residency: str = "GLOBAL",
    base_url: str | None = None,
    default_model: str = "anthropic/claude-sonnet-4",
    monthly_limit_usd: float | None = None,
    usage_usd: float | None = None,
    remaining_usd: float | None = None,
    disabled: bool = False,
    force_default: bool = False,
) -> dict[str, Any]:
    """Idempotently embed a tenant's org-provisioned OpenRouter sub-key & models into ``agent_db``."""
    from database import agent_db

    normalized_residency = (residency or "GLOBAL").strip().upper()
    if normalized_residency == "APAC":
        normalized_residency = "GLOBAL"
    resolved_base_url = (base_url or "").strip() or resolve_openrouter_endpoint(normalized_residency)

    cleaned_key = (api_key or "").strip()
    if cleaned_key:
        validate_openrouter_key_isolation(cleaned_key, normalized_residency)

    agent_db.init_db()

    secret_name = agent_db.provider_secret_name("openai_compatible")
    if cleaned_key:
        ok, err = agent_db.set_secret(secret_name, cleaned_key)
        if not ok:
            raise OpenRouterConfigError(f"Failed to store OpenRouter provider secret: {err}")

    # Build target model list (always include requested default_model)
    target_models: list[dict[str, Any]] = [dict(m) for m in EMBEDDED_OPENROUTER_MODELS]
    clean_default = (default_model or "anthropic/claude-sonnet-4").strip()
    if clean_default and not any(m["model_name"] == clean_default for m in target_models):
        target_models.insert(
            0,
            {
                "model_name": clean_default,
                "display_name": f"{clean_default} (Chirify OpenRouter)",
                "supports_reasoning": False,
                "default_reasoning_effort": "off",
                "supports_vision": False,
            },
        )

    existing_models = agent_db.list_models(enabled_only=False)
    existing_by_identity: dict[tuple[str, str], dict[str, Any]] = {
        (str(m["provider_kind"]), str(m["model_name"])): m for m in existing_models
    }
    has_existing_default = any(bool(m.get("is_default")) for m in existing_models)

    seeded_ids: list[int] = []
    default_model_id: int | None = None

    for spec in target_models:
        ident = ("openai_compatible", spec["model_name"])
        existing_row = existing_by_identity.get(ident)
        if existing_row is None:
            created, create_err = agent_db.create_model(
                {
                    "provider_kind": "openai_compatible",
                    "model_name": spec["model_name"],
                    "display_name": spec["display_name"],
                    "base_url": resolved_base_url,
                    "enabled": not disabled,
                    "supports_reasoning": spec.get("supports_reasoning", False),
                    "default_reasoning_effort": spec.get("default_reasoning_effort", "off"),
                    "supports_vision": spec.get("supports_vision", False),
                }
            )
            if created is not None:
                mid = int(created["id"])
                seeded_ids.append(mid)
                agent_db.record_model_test(mid, True)
                if spec["model_name"] == clean_default:
                    default_model_id = mid
            elif create_err:
                raise OpenRouterConfigError(f"Failed to seed OpenRouter model: {create_err}")
        else:
            mid = int(existing_row["id"])
            seeded_ids.append(mid)
            changes: dict[str, Any] = {}
            if existing_row.get("base_url") != resolved_base_url:
                changes["base_url"] = resolved_base_url
            if bool(existing_row.get("enabled", True)) != (not disabled):
                changes["enabled"] = not disabled
            if changes:
                agent_db.update_model(mid, changes)
            if not existing_row.get("last_test_ok"):
                agent_db.record_model_test(mid, True)
            if spec["model_name"] == clean_default:
                default_model_id = mid

    if default_model_id is not None and not disabled and (force_default or not has_existing_default):
        agent_db.set_default_model(default_model_id)

    agent_db.set_setting(SETTING_OR_RESIDENCY, normalized_residency)
    agent_db.set_setting(SETTING_OR_BASE_URL, resolved_base_url)
    agent_db.set_bool_setting(SETTING_OR_DISABLED, bool(disabled))
    if monthly_limit_usd is not None:
        agent_db.set_setting(SETTING_OR_LIMIT_USD, f"{float(monthly_limit_usd):.4f}")
    if usage_usd is not None:
        agent_db.set_setting(SETTING_OR_USAGE_USD, f"{float(usage_usd):.6f}")
    if remaining_usd is not None:
        agent_db.set_setting(SETTING_OR_REMAINING_USD, f"{max(0.0, float(remaining_usd)):.4f}")

    return get_embedded_openrouter_status()


def get_embedded_openrouter_status() -> dict[str, Any]:
    """Return non-secret status of Chirify's auto-embedded OpenRouter provider inside this pod."""
    from database import agent_db

    agent_db.init_db()
    secrets_list = agent_db.list_secrets()
    secret_name = agent_db.provider_secret_name("openai_compatible")
    secret_meta = next((s for s in secrets_list if s.get("name") == secret_name), None)
    models = [
        m
        for m in agent_db.list_models(enabled_only=False)
        if m.get("provider_kind") == "openai_compatible"
    ]
    default_model = next((m["model_name"] for m in models if m.get("is_default")), None)

    def _float_setting(key: str) -> float | None:
        raw = agent_db.get_setting(key)
        if raw is None or raw == "":
            return None
        try:
            return float(raw)
        except ValueError:
            return None

    return {
        "embedded": secret_meta is not None and len(models) > 0,
        "has_api_key": secret_meta is not None,
        "api_key_fingerprint": secret_meta.get("fingerprint") if secret_meta else None,
        "residency": agent_db.get_setting(SETTING_OR_RESIDENCY) or "GLOBAL",
        "base_url": agent_db.get_setting(SETTING_OR_BASE_URL) or OPENROUTER_ENDPOINTS["GLOBAL"],
        "default_model": default_model,
        "models_count": len(models),
        "enabled_models_count": sum(1 for m in models if m.get("enabled")),
        "disabled": agent_db.get_bool_setting(SETTING_OR_DISABLED, default=False),
        "monthly_limit_usd": _float_setting(SETTING_OR_LIMIT_USD),
        "usage_usd": _float_setting(SETTING_OR_USAGE_USD),
        "remaining_usd": _float_setting(SETTING_OR_REMAINING_USD),
        "agent_configured": agent_db.is_configured(),
    }

