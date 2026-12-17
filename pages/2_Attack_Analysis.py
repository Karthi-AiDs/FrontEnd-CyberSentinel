"""
Page 2 — Attack Analysis (Phase D02)

Visualizes the directed agent-tool-service-resource graph returned by the D01
API, distinguishing configured relationships from potential attack paths, and
displays risk and blast-radius summaries.
"""

from __future__ import annotations

import streamlit as st

from api_client import CyberSentinelApiClient
from components.graph_view import create_plotly_figure
from components.styling import inject_dark_theme_css, render_page_header, render_sidebar_status
from config import load_config
from state import get_latest_run_result, init_session_state


st.set_page_config(
    page_title="Attack Analysis — CyberSentinel",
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
    "Attack Analysis",
    "Inspect how a suspicious event may reach connected tools, services, and resources.",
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

graph_data = latest.get("graph")
if isinstance(graph_data, dict):
    st.subheader("System Topology & Potential Reachability Graph")
    if graph_data.get("truncated"):
        notes = [n for n in (latest.get("truncation_notes") or []) if "graph" in n.lower()]
        st.warning(
            "Graph output was bounded/truncated by the API"
            + (f": {'; '.join(notes)}" if notes else ".")
        )

    g1, g2, g3, g4 = st.columns(4)
    g1.metric("Nodes", graph_data.get("nodes_count", 0))
    g2.metric("Total Edges", graph_data.get("edges_count", 0))
    g3.metric("Configured Edges", graph_data.get("configured_edges_count", 0))
    g4.metric("Potential Path Edges", graph_data.get("potential_path_edges_count", 0))

    fig = create_plotly_figure(graph_data)
    st.plotly_chart(fig, use_container_width=True)

    semantics_note = graph_data.get(
        "edge_semantics_note",
        "Potential graph reachability does not prove actual agent compromise or exploitation.",
    )
    st.info(f"**Reachability Caveat:** {semantics_note}")
else:
    st.info("No topology graph data was returned for this scenario.")

st.divider()
col_risk, col_blast = st.columns(2)

with col_risk:
    st.subheader("Risk Assessment")
    risk_level = latest.get("risk_level")
    risk_score = latest.get("risk_score")
    if risk_level is not None and risk_score is not None:
        r1, r2 = st.columns(2)
        r1.metric("Risk Level", str(risk_level))
        r2.metric("Risk Score", f"{float(risk_score):.1f} / 100")
    else:
        st.info("Risk assessment is not applicable (no threat signals detected).")

with col_blast:
    st.subheader("Blast-Radius Summary")
    blast = latest.get("blast_radius")
    if isinstance(blast, dict):
        b1, b2, b3 = st.columns(3)
        b1.metric("Blast Score", f"{float(blast.get('score', 0.0)):.2f}")
        b2.metric("Affected Nodes", int(blast.get("affected_count", 0)))
        b3.metric("Graph Coverage", f"{float(blast.get('graph_coverage_pct', 0.0)):.1f}%")
        services = blast.get("affected_services") or []
        targets = blast.get("sensitive_targets") or []
        st.markdown(f"**Affected Services:** {', '.join(services) if services else 'None'}")
        st.markdown(f"**Reachable Sensitive Targets:** {', '.join(targets) if targets else 'None'}")
    else:
        st.info("No blast-radius exposure calculated (normal operation / no threat).")

st.divider()
st.subheader("Calculated Potential Propagation Paths")
paths = latest.get("propagation_paths") or []
if paths:
    path_rows = [
        {
            "Path ID": p.get("path_id", ""),
            "Source": p.get("source_id", ""),
            "Target": p.get("target_id", ""),
            "Hops": p.get("hops", 0),
            "Sequence": " -> ".join(p.get("nodes") or []),
            "Potential Only": bool(p.get("is_potential_only", True)),
        }
        for p in paths
        if isinstance(p, dict)
    ]
    st.dataframe(path_rows, use_container_width=True, hide_index=True)
else:
    st.info("No potential attack propagation paths were calculated for this scenario.")
