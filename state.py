"""
CyberSentinel Frontend — Session State Helpers (Phase D02)

Keeps the latest scenario result across Streamlit page navigation and prevents
automatic or duplicate scenario runs during widget reruns.
"""

from __future__ import annotations

from typing import Any, MutableMapping


KEY_SCENARIOS = "demo_scenarios"
KEY_SELECTED_SCENARIO = "selected_scenario_id"
KEY_LATEST_RESULT = "latest_run_result"
KEY_LAST_ERROR = "latest_run_error"
KEY_RUN_IN_PROGRESS = "demo_run_in_progress"


def init_session_state(session_state: MutableMapping[str, Any]) -> None:
    """Initialize expected session-state keys idempotently."""
    session_state.setdefault(KEY_SCENARIOS, [])
    session_state.setdefault(KEY_SELECTED_SCENARIO, None)
    session_state.setdefault(KEY_LATEST_RESULT, None)
    session_state.setdefault(KEY_LAST_ERROR, None)
    session_state.setdefault(KEY_RUN_IN_PROGRESS, False)


def set_latest_run_result(
    session_state: MutableMapping[str, Any],
    result: dict[str, Any],
) -> None:
    """Store the latest successful scenario run result and clear prior errors."""
    init_session_state(session_state)
    session_state[KEY_LATEST_RESULT] = result
    session_state[KEY_LAST_ERROR] = None


def get_latest_run_result(
    session_state: MutableMapping[str, Any],
) -> dict[str, Any] | None:
    """Retrieve the latest stored scenario run result, if any."""
    result = session_state.get(KEY_LATEST_RESULT)
    return result if isinstance(result, dict) else None


def should_execute_run(
    session_state: MutableMapping[str, Any],
    *,
    button_clicked: bool,
) -> bool:
    """Return True only on an explicit button click when no run is already in progress."""
    init_session_state(session_state)
    if not button_clicked:
        return False
    return not bool(session_state.get(KEY_RUN_IN_PROGRESS, False))
