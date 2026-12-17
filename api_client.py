"""
CyberSentinel Frontend — Local FastAPI Client (Phase D02)

Reusable HTTP client for the D01 demonstration endpoints:
- GET /health
- GET /api/v1/demo/scenarios
- POST /api/v1/demo/scenarios/{scenario_id}/run
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from urllib.parse import quote
import requests

from config import FrontendConfig


class ApiClientError(Exception):
    """Sanitized, user-friendly error raised when the local API call fails."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        error_code: str = "ApiError",
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.error_code = error_code


@dataclass(frozen=True)
class HealthStatus:
    """Parsed readiness response from GET /health."""

    healthy: bool
    status: str
    service: str
    version: str
    detail: str = ""


class CyberSentinelApiClient:
    """Thin, timeout-bounded client for the local CyberSentinel D01 FastAPI adapter."""

    def __init__(
        self,
        config: FrontendConfig,
        session: requests.Session | None = None,
    ) -> None:
        self.config = config
        self._session = session or requests.Session()

    def _headers(self) -> dict[str, str]:
        if not self.config.has_api_key:
            raise ApiClientError(
                "Operator API key is not configured. Set CYBERSENTINEL_OPERATOR_API_KEY "
                "in your local environment or .streamlit/secrets.toml before running requests.",
                status_code=None,
                error_code="MissingApiKey",
            )
        return {
            "X-API-Key": self.config.operator_api_key,
            "Accept": "application/json",
        }

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        require_auth: bool = True,
    ) -> dict[str, Any]:
        url = f"{self.config.api_base_url}{path}"
        headers = self._headers() if require_auth else {"Accept": "application/json"}

        try:
            response = self._session.request(
                method=method,
                url=url,
                headers=headers,
                timeout=self.config.request_timeout_seconds,
            )
        except requests.Timeout as exc:
            raise ApiClientError(
                f"Local backend request timed out after {self.config.request_timeout_seconds:.0f}s "
                f"at {self.config.api_base_url}.",
                error_code="Timeout",
            ) from exc
        except requests.ConnectionError as exc:
            raise ApiClientError(
                f"Cannot reach local CyberSentinel backend at {self.config.api_base_url}. "
                "Ensure FastAPI is running on localhost.",
                error_code="BackendUnavailable",
            ) from exc
        except requests.RequestException as exc:
            raise ApiClientError(
                "Unexpected network error while communicating with the local backend.",
                error_code="RequestFailed",
            ) from exc

        return self._handle_response(response)

    def _handle_response(self, response: requests.Response) -> dict[str, Any]:
        code = response.status_code

        if code == 200:
            try:
                payload = response.json()
            except ValueError as exc:
                raise ApiClientError(
                    "Local backend returned an invalid JSON response.",
                    status_code=code,
                    error_code="InvalidResponse",
                ) from exc
            if not isinstance(payload, dict):
                raise ApiClientError(
                    "Local backend returned an unexpected response structure.",
                    status_code=code,
                    error_code="InvalidResponse",
                )
            return payload

        if code == 401:
            raise ApiClientError(
                "Authentication failed (HTTP 401). Verify your local operator API key.",
                status_code=code,
                error_code="Unauthorized",
            )
        if code == 403:
            raise ApiClientError(
                "Insufficient permissions (HTTP 403). An operator API key is required to run scenarios.",
                status_code=code,
                error_code="Forbidden",
            )
        if code == 404:
            raise ApiClientError(
                "Requested scenario was not found (HTTP 404).",
                status_code=code,
                error_code="NotFound",
            )
        if code == 409:
            raise ApiClientError(
                "Another simulation run is currently in progress (HTTP 409). Please wait a moment and retry.",
                status_code=code,
                error_code="Conflict",
            )
        if code == 429:
            retry_after = response.headers.get("Retry-After", "").strip()
            suffix = f" Retry after {retry_after}s." if retry_after else ""
            raise ApiClientError(
                f"Rate limit exceeded (HTTP 429).{suffix}",
                status_code=code,
                error_code="RateLimitExceeded",
            )
        if code == 503:
            raise ApiClientError(
                "Local backend service is unavailable or API keys are not configured on the server (HTTP 503).",
                status_code=code,
                error_code="ServiceUnavailable",
            )
        if code >= 500:
            raise ApiClientError(
                f"Local backend encountered an internal server error (HTTP {code}).",
                status_code=code,
                error_code="InternalServerError",
            )

        raise ApiClientError(
            f"Local backend returned unexpected status HTTP {code}.",
            status_code=code,
            error_code="UnexpectedStatus",
        )

    def check_health(self) -> HealthStatus:
        """Check local FastAPI readiness via GET /health."""
        try:
            payload = self._request_json("GET", "/health", require_auth=False)
            return HealthStatus(
                healthy=(payload.get("status") == "healthy"),
                status=str(payload.get("status", "unknown")),
                service=str(payload.get("service", "CyberSentinel")),
                version=str(payload.get("version", "unknown")),
            )
        except ApiClientError as exc:
            return HealthStatus(
                healthy=False,
                status="unavailable",
                service="CyberSentinel",
                version="unknown",
                detail=exc.message,
            )

    def list_scenarios(self) -> list[dict[str, Any]]:
        """Fetch the 7 approved synthetic scenarios from GET /api/v1/demo/scenarios."""
        payload = self._request_json("GET", "/api/v1/demo/scenarios", require_auth=True)
        scenarios = payload.get("scenarios")
        if not isinstance(scenarios, list):
            raise ApiClientError(
                "Backend scenario listing response is missing the 'scenarios' list.",
                status_code=200,
                error_code="IncompleteResponse",
            )
        validated: list[dict[str, Any]] = []
        for item in scenarios:
            if isinstance(item, dict) and "scenario_id" in item and "title" in item:
                validated.append(item)
        if not validated:
            raise ApiClientError(
                "Backend scenario listing returned no valid scenarios.",
                status_code=200,
                error_code="IncompleteResponse",
            )
        return validated

    def run_scenario(self, scenario_id: str) -> dict[str, Any]:
        """Execute one approved scenario via POST /api/v1/demo/scenarios/{scenario_id}/run."""
        clean_id = scenario_id.strip()
        if not clean_id:
            raise ApiClientError(
                "Scenario ID must not be empty.",
                error_code="InvalidScenarioId",
            )
        encoded_id = quote(clean_id, safe="")
        payload = self._request_json(
            "POST",
            f"/api/v1/demo/scenarios/{encoded_id}/run",
            require_auth=True,
        )
        required_keys = (
            "scenario_id",
            "events_count",
            "denied_actions_count",
            "signals_count",
            "suspicious_behavior_detected",
        )
        missing = [k for k in required_keys if k not in payload]
        if missing:
            raise ApiClientError(
                f"Incomplete scenario run response from backend (missing: {', '.join(missing)}).",
                status_code=200,
                error_code="IncompleteResponse",
            )
        for int_key in ("events_count", "denied_actions_count", "signals_count"):
            if isinstance(payload[int_key], bool) or not isinstance(payload[int_key], int):
                raise ApiClientError(
                    f"Malformed scenario run response from backend (invalid type for '{int_key}').",
                    status_code=200,
                    error_code="IncompleteResponse",
                )
        if not isinstance(payload["suspicious_behavior_detected"], bool):
            raise ApiClientError(
                "Malformed scenario run response from backend (invalid type for 'suspicious_behavior_detected').",
                status_code=200,
                error_code="IncompleteResponse",
            )
        return payload
