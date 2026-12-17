"""
CyberSentinel Frontend — Local Configuration Loader (Phase D02)

Loads the local FastAPI base URL and operator API key from environment
variables or Streamlit secrets without ever hardcoding or exposing secrets.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from typing import Mapping


DEFAULT_API_BASE_URL = "http://127.0.0.1:8000"
DEFAULT_REQUEST_TIMEOUT_SECONDS = 15.0


@dataclass(frozen=True)
class FrontendConfig:
    """Immutable frontend runtime configuration."""

    api_base_url: str = DEFAULT_API_BASE_URL
    operator_api_key: str = ""
    request_timeout_seconds: float = DEFAULT_REQUEST_TIMEOUT_SECONDS

    @property
    def has_api_key(self) -> bool:
        return bool(self.operator_api_key.strip())


def _normalize_base_url(raw_url: str) -> str:
    cleaned = raw_url.strip().rstrip("/")
    return cleaned or DEFAULT_API_BASE_URL


def _read_streamlit_secrets() -> Mapping[str, object]:
    """Safely read st.secrets when running inside Streamlit without crashing if absent."""
    try:
        import streamlit as st

        secrets = getattr(st, "secrets", None)
        if secrets is None:
            return {}
        return dict(secrets)
    except Exception:
        return {}


def load_config(
    env: Mapping[str, str] | None = None,
    secrets: Mapping[str, object] | None = None,
) -> FrontendConfig:
    """Load frontend config from environment variables, falling back to Streamlit secrets.

    Environment variables:
    - CYBERSENTINEL_API_BASE_URL (default: http://127.0.0.1:8000)
    - CYBERSENTINEL_OPERATOR_API_KEY (or CYBERSENTINEL_API_KEY)
    - CYBERSENTINEL_REQUEST_TIMEOUT_SECONDS (default: 15.0)
    """
    env_map = os.environ if env is None else env
    sec_map = _read_streamlit_secrets() if secrets is None else secrets

    raw_url = (
        env_map.get("CYBERSENTINEL_API_BASE_URL")
        or str(sec_map.get("CYBERSENTINEL_API_BASE_URL") or "")
        or DEFAULT_API_BASE_URL
    )
    api_base_url = _normalize_base_url(raw_url)

    raw_key = (
        env_map.get("CYBERSENTINEL_OPERATOR_API_KEY")
        or env_map.get("CYBERSENTINEL_API_KEY")
        or str(sec_map.get("CYBERSENTINEL_OPERATOR_API_KEY") or "")
        or str(sec_map.get("CYBERSENTINEL_API_KEY") or "")
    )
    operator_api_key = raw_key.strip()

    raw_timeout = (
        env_map.get("CYBERSENTINEL_REQUEST_TIMEOUT_SECONDS")
        or str(sec_map.get("CYBERSENTINEL_REQUEST_TIMEOUT_SECONDS") or "")
    )
    timeout_seconds = DEFAULT_REQUEST_TIMEOUT_SECONDS
    if raw_timeout.strip():
        try:
            parsed = float(raw_timeout.strip())
            if parsed > 0:
                timeout_seconds = parsed
        except ValueError:
            pass

    return FrontendConfig(
        api_base_url=api_base_url,
        operator_api_key=operator_api_key,
        request_timeout_seconds=timeout_seconds,
    )
