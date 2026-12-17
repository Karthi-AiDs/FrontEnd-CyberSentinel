"""
Page 3 — Containment & Results (Phase D02)

Displays advisory-only selective containment recommendations, preserved healthy
components, incident summaries, and risk/blast-radius context.
Strictly read-only: NO execution or approval buttons exist.
"""

from __future__ import annotations

import streamlit as st

from api_client import CyberSentinelApiClient
from components.metrics import extract_containment_view
from components.styling import inject_dark_theme_css, render_page_header, render_sidebar_status
from config import load_config
from state import get_latest_run_result, init_session_state


st.set_page_config(
    page_title="Containment & Results — CyberSentinel",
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
    "Containment & Results",
    "Review advisory-only selective containment recommendations and preserved healthy components.",
)

latest = get_latest_run_result(st.session_state)
if latest is None:
    st.info("No simulation result is loaded yet. Run a scenario on **Attack Simulation** first.")
    st.page_link("pages/1_Attack_Simulation.py", label="Go to Attack Simulation")
    st.stop()

st.caption(
    f"Showing latest run: **{latest.get('title', latest.get('scenario_id'))}** "
    f"(`{latest.get('scenario_id')}`)"
)

containment = extract_containment_view(latest)

st.markdown(
    """
    <div class="cs-card">
        <strong>Why Selective Containment?</strong><br/>
        Instead of shutting down every agent in the system, CyberSentinel recommends isolating
        only the smallest risky boundary (such as revoking a specific tool or restricting a single
        relationship) so that healthy agents, services, and workflows continue operating normally.
    </div>
    """,
    unsafe_allow_html=True,
)

if not containment["has_containment"]:
    st.success("**No containment recommendation required.**")
else:
    st.warning(
        f"**Advisory Containment Only** — `requires_approval={containment['requires_approval']}`, "
        f"`is_executed={containment['is_executed']}`. No real containment has been performed."
    )

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Primary Action", str(containment.get("primary_action") or "NONE"))
    c2.metric("Plan Status", str(containment.get("status") or "UNKNOWN"))
    c3.metric("requires_approval", str(containment["requires_approval"]))
    c4.metric("is_executed", str(containment["is_executed"]))

    if containment["summary"]:
        st.markdown(f"**Plan Summary:** {containment['summary']}")

    recs = containment["recommendations"]
    if recs:
        st.subheader("Recommended Actions (Advisory Only)")
        rec_rows = [
            {
                "Priority": r.get("priority", 1),
                "Action": r.get("action_type", ""),
                "Target": r.get("target_id", ""),
                "Target Type": r.get("target_type", ""),
                "Scope": r.get("scope_level", ""),
                "Reason": r.get("reason", ""),
                "Requires Approval": r.get("requires_approval", True),
                "Executed": r.get("is_executed", False),
            }
            for r in recs
        ]
        st.dataframe(rec_rows, use_container_width=True, hide_index=True)

    preserved = containment["preserved_healthy_nodes"]
    st.subheader("Preserved Healthy Components")
    if preserved:
        st.success(", ".join(preserved))
    else:
        st.info("No downstream healthy components were listed as preserved for this plan.")

st.divider()
col_inc, col_summary = st.columns(2)

with col_inc:
    st.subheader("Correlated Incidents")
    incidents = latest.get("incidents") or []
    if incidents:
        inc_rows = [
            {
                "Incident ID": inc.get("incident_id", ""),
                "Severity": inc.get("severity", ""),
                "Status": inc.get("status", ""),
                "Source": inc.get("source_id", ""),
                "Risk Score": inc.get("risk_score", 0.0),
                "Signals": inc.get("signal_count", 0),
                "Summary": inc.get("summary", ""),
            }
            for inc in incidents
            if isinstance(inc, dict)
        ]
        st.dataframe(inc_rows, use_container_width=True, hide_index=True)
    else:
        st.info("No security incidents were created for this scenario.")

with col_summary:
    st.subheader("Risk & Blast-Radius Context")
    risk_level = latest.get("risk_level")
    risk_score = latest.get("risk_score")
    blast = latest.get("blast_radius")
    if risk_level is not None and risk_score is not None:
        st.markdown(f"- **Risk Assessment:** `{risk_level}` (`{float(risk_score):.1f} / 100`)")
    else:
        st.markdown("- **Risk Assessment:** Not applicable (no threat detected)")

    if isinstance(blast, dict):
        st.markdown(
            f"- **Blast Radius:** Score `{float(blast.get('score', 0.0)):.2f}`, "
            f"`{int(blast.get('affected_count', 0))}` affected node(s), "
            f"`{float(blast.get('graph_coverage_pct', 0.0)):.1f}%` graph coverage"
        )
    else:
        st.markdown("- **Blast Radius:** Not applicable (no threat detected)")

    limitations = latest.get("limitations") or []
    if limitations:
        st.markdown("**System Limitations:**")
        for lim in limitations:
            st.markdown(f"- {lim}")
