"""
CyberSentinel — Streamlit Mini-Project Entry Point (Phase D02)

Run locally with:
    streamlit run app.py
"""

from __future__ import annotations

import streamlit as st

from api_client import CyberSentinelApiClient
from components.styling import inject_dark_theme_css, render_page_header, render_sidebar_status
from config import load_config
from state import get_latest_run_result, init_session_state


st.set_page_config(
    page_title="CyberSentinel — Multi-Agent Security Demo",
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
    "CyberSentinel",
    "A Graph-Based Framework for Runtime Detection and Selective Containment of Cascading Attacks in Multi-Agent Systems",
)

st.markdown(
    """
    <div class="cs-card">
        <strong>Project Overview</strong><br/>
        CyberSentinel demonstrates how a multi-agent system's telemetry can be evaluated
        through policy authorization, rule-based threat detection, directed graph reachability,
        risk &amp; blast-radius scoring, and <em>advisory-only</em> selective containment.
        All demonstrations run locally against synthetic scenarios without connecting to live agents
        or cloud infrastructure.
    </div>
    """,
    unsafe_allow_html=True,
)

col1, col2, col3 = st.columns(3)
with col1:
    st.markdown(
        """
        <div class="cs-card">
            <strong>1. Attack Simulation</strong><br/>
            <span class="cs-muted">Select and run one of seven synthetic scenarios, inspect telemetry counts, denied actions, and detection evidence.</span>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.page_link("pages/1_Attack_Simulation.py", label="Open Attack Simulation")

with col2:
    st.markdown(
        """
        <div class="cs-card">
            <strong>2. Attack Analysis</strong><br/>
            <span class="cs-muted">Explore the directed agent-tool-service-resource graph, potential propagation paths, risk score, and blast radius.</span>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.page_link("pages/2_Attack_Analysis.py", label="Open Attack Analysis")

with col3:
    st.markdown(
        """
        <div class="cs-card">
            <strong>3. Containment & Results</strong><br/>
            <span class="cs-muted">Review advisory-only selective containment recommendations, preserved healthy nodes, and incident summaries.</span>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.page_link("pages/3_Containment_Results.py", label="Open Containment & Results")

latest = get_latest_run_result(st.session_state)
if latest is not None:
    st.info(
        f"Latest simulation in session: **{latest.get('scenario_id')}** "
        f"({latest.get('events_count', 0)} events, {latest.get('signals_count', 0)} signals). "
        "Navigate to Attack Analysis or Containment & Results to inspect it."
    )

st.divider()
with st.expander("Previously Verified Backend Evaluation Summary (Static Reference)", expanded=False):
    st.caption(
        "Note: This summary reflects a previously verified offline backend evaluation "
        "(not a live D01 API result and not a claim of real-world detection accuracy)."
    )
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Controlled Synthetic Cases", "27")
    m2.metric("Attack Cases", "13")
    m3.metric("Benign Cases", "14")
    m4.metric("Accepted Backend Pass Rate", "27 / 27")
