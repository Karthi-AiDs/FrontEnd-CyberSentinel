"""
Page 1 — Attack Simulation (Phase D02)

Allows selecting and running one of the seven approved synthetic scenarios via
POST /api/v1/demo/scenarios/{scenario_id}/run without automatic reruns.
"""

from __future__ import annotations

import html
import streamlit as st

from api_client import ApiClientError, CyberSentinelApiClient
from components.metrics import (
    build_evidence_rows,
    build_plain_english_explanation,
    summarize_simulation_metrics,
)
from components.styling import inject_dark_theme_css, render_page_header, render_sidebar_status
from config import load_config
from state import (
    KEY_LAST_ERROR,
    KEY_RUN_IN_PROGRESS,
    KEY_SCENARIOS,
    KEY_SELECTED_SCENARIO,
    get_latest_run_result,
    init_session_state,
    set_latest_run_result,
    should_execute_run,
)


st.set_page_config(
    page_title="Attack Simulation — CyberSentinel",
    page_icon="🛡️",
    layout="wide",
)

init_session_state(st.session_state)
config = load_config()
client = CyberSentinelApiClient(config)
health = client.check_health()

inject_dark_theme_css()
render_sidebar_status(health, config)
render_page_header(
    "Attack Simulation",
    "Run a controlled synthetic multi-agent scenario and inspect detection signals and policy denials.",
)

# Load available scenarios from D01 API (listing only; never auto-executes a run)
if not st.session_state[KEY_SCENARIOS] and health.healthy and config.has_api_key:
    try:
        st.session_state[KEY_SCENARIOS] = client.list_scenarios()
        st.session_state[KEY_LAST_ERROR] = None
    except ApiClientError as exc:
        st.session_state[KEY_LAST_ERROR] = exc.message

col_refresh, _ = st.columns([1, 4])
with col_refresh:
    if st.button("Refresh Scenario List"):
        try:
            st.session_state[KEY_SCENARIOS] = client.list_scenarios()
            st.session_state[KEY_LAST_ERROR] = None
        except ApiClientError as exc:
            st.session_state[KEY_LAST_ERROR] = exc.message

scenarios = st.session_state[KEY_SCENARIOS]
if not scenarios:
    if st.session_state[KEY_LAST_ERROR]:
        st.error(st.session_state[KEY_LAST_ERROR])
    elif not health.healthy:
        st.warning("Local FastAPI backend is not reachable at " + config.api_base_url)
    elif not config.has_api_key:
        st.warning(
            "Operator API key is missing. Set `CYBERSENTINEL_OPERATOR_API_KEY` locally and refresh."
        )
    st.stop()

scenario_by_id = {item["scenario_id"]: item for item in scenarios}
scenario_ids = list(scenario_by_id.keys())

default_idx = 0
if st.session_state[KEY_SELECTED_SCENARIO] in scenario_ids:
    default_idx = scenario_ids.index(st.session_state[KEY_SELECTED_SCENARIO])

selected_id = st.selectbox(
    "Select Synthetic Scenario",
    options=scenario_ids,
    index=default_idx,
    format_func=lambda sid: f"{sid} — {scenario_by_id[sid]['title']}",
)
st.session_state[KEY_SELECTED_SCENARIO] = selected_id

selected_meta = scenario_by_id[selected_id]
safe_title = html.escape(str(selected_meta["title"]))
safe_id = html.escape(str(selected_id))
safe_desc = html.escape(str(selected_meta["description"]))
st.markdown(
    f"""
    <div class="cs-card">
        <strong>{safe_title}</strong> (<code>{safe_id}</code>)<br/>
        <span class="cs-muted">{safe_desc}</span>
    </div>
    """,
    unsafe_allow_html=True,
)

run_clicked = st.button("Run Simulation", type="primary")
if should_execute_run(st.session_state, button_clicked=run_clicked):
    st.session_state[KEY_RUN_IN_PROGRESS] = True
    try:
        with st.spinner(f"Running {selected_id} in isolated synthetic environment..."):
            result = client.run_scenario(selected_id)
        set_latest_run_result(st.session_state, result)
    except ApiClientError as exc:
        st.session_state[KEY_LAST_ERROR] = exc.message
    finally:
        st.session_state[KEY_RUN_IN_PROGRESS] = False

if st.session_state[KEY_LAST_ERROR]:
    st.error(st.session_state[KEY_LAST_ERROR])

latest = get_latest_run_result(st.session_state)
if latest is None:
    st.info("Select a scenario above and click **Run Simulation** to execute a controlled run.")
    st.stop()

metrics = summarize_simulation_metrics(latest)
st.divider()
st.subheader(f"Simulation Result: {metrics['title']} ({metrics['scenario_id']})")

safe_status = html.escape(str(metrics["threat_status_label"]))
safe_explanation = html.escape(build_plain_english_explanation(latest))
if metrics["suspicious_behavior_detected"]:
    st.markdown(
        f"""
        <div class="cs-card-threat">
            <strong>Status: {safe_status}</strong><br/>
            {safe_explanation}
        </div>
        """,
        unsafe_allow_html=True,
    )
else:
    st.markdown(
        f"""
        <div class="cs-card-safe">
            <strong>Status: {safe_status}</strong><br/>
            {safe_explanation}
        </div>
        """,
        unsafe_allow_html=True,
    )

m1, m2, m3, m4 = st.columns(4)
m1.metric("Total Events", metrics["events_count"])
m2.metric("Denied Actions", metrics["denied_actions_count"])
m3.metric("Detection Signals", metrics["signals_count"])
m4.metric("Primary Source Agent", metrics["primary_source_id"] or "None")

rules_text = ", ".join(metrics["triggered_rule_ids"]) if metrics["triggered_rule_ids"] else "None"
st.markdown(f"**Triggered Detection Rules:** `{rules_text}`")

if latest.get("truncated") and latest.get("truncation_notes"):
    st.warning("Truncated response fields: " + "; ".join(latest["truncation_notes"]))

st.subheader("Key Evidence")
evidence_rows = build_evidence_rows(latest)
if evidence_rows:
    st.dataframe(evidence_rows, use_container_width=True, hide_index=True)
else:
    st.info("No threat signals or denied actions were recorded for this scenario.")
