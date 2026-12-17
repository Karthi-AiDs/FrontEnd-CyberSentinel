"""
CyberSentinel Frontend — NetworkX & Plotly Attack Graph View (Phase D02)

Builds a directed graph from the D01 `graph` payload, visually distinguishing:
- Node categories: AGENT, TOOL, SERVICE, RESOURCE (plus primary source highlight)
- Edge kinds: CONFIGURED_RELATIONSHIP vs. POTENTIAL_ATTACK_PATH_EDGE

Does NOT fabricate nodes, edges, or paths, and explicitly states that potential
reachability does not prove actual compromise.
"""

from __future__ import annotations

from typing import Any
import networkx as nx
import plotly.graph_objects as go


_LAYER_X = {
    "AGENT": 0.0,
    "TOOL": 1.0,
    "SERVICE": 2.0,
    "RESOURCE": 3.0,
}

_NODE_COLORS = {
    "AGENT": "#06B6D4",
    "TOOL": "#6366F1",
    "SERVICE": "#10B981",
    "RESOURCE": "#F59E0B",
}

_NODE_SYMBOLS = {
    "AGENT": "circle",
    "TOOL": "diamond",
    "SERVICE": "square",
    "RESOURCE": "hexagon",
}


def classify_graph_edges(graph_data: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """Separate configured policy relationships from potential attack path edges."""
    configured: list[dict[str, Any]] = []
    potential: list[dict[str, Any]] = []

    for edge in graph_data.get("edges") or []:
        if not isinstance(edge, dict):
            continue
        if edge.get("edge_kind") == "POTENTIAL_ATTACK_PATH_EDGE" or edge.get("is_potential_only"):
            potential.append(edge)
        else:
            configured.append(edge)

    return {"configured": configured, "potential": potential}


def build_networkx_graph(graph_data: dict[str, Any]) -> nx.DiGraph:
    """Build a directed NetworkX MultiDiGraph/DiGraph from the D01 graph payload."""
    dg = nx.DiGraph()

    for node in graph_data.get("nodes") or []:
        if not isinstance(node, dict):
            continue
        node_id = str(node.get("node_id", ""))
        if not node_id:
            continue
        dg.add_node(
            node_id,
            name=str(node.get("name", node_id)),
            node_type=str(node.get("node_type", "UNKNOWN")),
            status=str(node.get("status", "ACTIVE")),
            sensitivity=node.get("sensitivity"),
            is_primary_source=bool(node.get("is_primary_source", False)),
        )

    for edge in graph_data.get("edges") or []:
        if not isinstance(edge, dict):
            continue
        src = str(edge.get("source_id", ""))
        dst = str(edge.get("target_id", ""))
        if not src or not dst or src not in dg.nodes or dst not in dg.nodes:
            continue
        edge_kind = str(edge.get("edge_kind", "CONFIGURED_RELATIONSHIP"))
        is_potential = bool(
            edge_kind == "POTENTIAL_ATTACK_PATH_EDGE" or edge.get("is_potential_only", False)
        )
        # Keep distinct edge metadata; if both configured & potential exist for (src, dst),
        # preserve potential_path flag so the visualization never loses reachability info.
        if dg.has_edge(src, dst):
            existing = dg[src][dst]
            if is_potential:
                existing["has_potential_path"] = True
                existing["potential_label"] = str(edge.get("label", ""))
            else:
                existing["has_configured"] = True
                existing["configured_label"] = str(edge.get("label", ""))
        else:
            dg.add_edge(
                src,
                dst,
                edge_id=str(edge.get("edge_id", f"{src}->{dst}")),
                edge_kind=edge_kind,
                relationship_type=edge.get("relationship_type"),
                label=str(edge.get("label", "")),
                has_configured=not is_potential,
                has_potential_path=is_potential,
                configured_label="" if is_potential else str(edge.get("label", "")),
                potential_label=str(edge.get("label", "")) if is_potential else "",
            )

    return dg


def compute_layered_positions(dg: nx.DiGraph) -> dict[str, tuple[float, float]]:
    """Compute deterministic, stable node coordinates grouped by node_type layer."""
    buckets: dict[str, list[str]] = {"AGENT": [], "TOOL": [], "SERVICE": [], "RESOURCE": [], "OTHER": []}
    for node_id, attrs in dg.nodes(data=True):
        ntype = str(attrs.get("node_type", "OTHER")).upper()
        if ntype in buckets:
            buckets[ntype].append(node_id)
        else:
            buckets["OTHER"].append(node_id)

    positions: dict[str, tuple[float, float]] = {}
    for layer_name, node_ids in buckets.items():
        node_ids_sorted = sorted(node_ids)
        x = _LAYER_X.get(layer_name, 4.0)
        count = len(node_ids_sorted)
        for idx, node_id in enumerate(node_ids_sorted):
            y = (count - 1) / 2.0 - idx if count > 1 else 0.0
            positions[node_id] = (x, y)
    return positions


def create_plotly_figure(graph_data: dict[str, Any]) -> go.Figure:
    """Create a static, interactive-hover Plotly figure from the D01 graph payload."""
    dg = build_networkx_graph(graph_data)
    pos = compute_layered_positions(dg)
    classified = classify_graph_edges(graph_data)

    fig = go.Figure()

    def _add_edge_trace(
        edges: list[dict[str, Any]],
        *,
        name: str,
        color: str,
        dash: str,
        width: float,
        y_offset: float,
    ) -> None:
        xs: list[float | None] = []
        ys: list[float | None] = []
        for edge in edges:
            src = str(edge.get("source_id", ""))
            dst = str(edge.get("target_id", ""))
            if src not in pos or dst not in pos:
                continue
            x0, y0 = pos[src]
            x1, y1 = pos[dst]
            xs.extend([x0, x1, None])
            ys.extend([y0 + y_offset, y1 + y_offset, None])
        if xs:
            fig.add_trace(
                go.Scatter(
                    x=xs,
                    y=ys,
                    mode="lines",
                    name=name,
                    line={"color": color, "width": width, "dash": dash},
                    hoverinfo="none",
                )
            )

    _add_edge_trace(
        classified["configured"],
        name="Configured Relationship",
        color="#64748B",
        dash="solid",
        width=1.8,
        y_offset=0.0,
    )
    _add_edge_trace(
        classified["potential"],
        name="Potential Attack Path (Reachability Only)",
        color="#EF4444",
        dash="dash",
        width=2.6,
        y_offset=0.04,
    )

    # Node traces grouped by node_type for clean legend
    for node_type in ("AGENT", "TOOL", "SERVICE", "RESOURCE"):
        nodes_of_type = [
            (nid, attrs)
            for nid, attrs in dg.nodes(data=True)
            if str(attrs.get("node_type", "")).upper() == node_type
        ]
        if not nodes_of_type:
            continue
        xs = [pos[nid][0] for nid, _ in nodes_of_type]
        ys = [pos[nid][1] for nid, _ in nodes_of_type]
        labels = [str(attrs.get("name", nid)) for nid, attrs in nodes_of_type]
        hovers = [
            (
                f"<b>{attrs.get('name', nid)}</b><br>"
                f"ID: {nid}<br>"
                f"Type: {node_type}<br>"
                f"Status: {attrs.get('status', 'ACTIVE')}"
                + ("<br><b>Primary Source Agent</b>" if attrs.get("is_primary_source") else "")
            )
            for nid, attrs in nodes_of_type
        ]
        line_colors = [
            "#F97316" if attrs.get("is_primary_source") else "#0B1120"
            for _, attrs in nodes_of_type
        ]
        line_widths = [3 if attrs.get("is_primary_source") else 1.5 for _, attrs in nodes_of_type]
        sizes = [24 if attrs.get("is_primary_source") else 18 for _, attrs in nodes_of_type]

        fig.add_trace(
            go.Scatter(
                x=xs,
                y=ys,
                mode="markers+text",
                name=node_type.title(),
                text=labels,
                textposition="bottom center",
                textfont={"color": "#E5E7EB", "size": 11},
                hovertext=hovers,
                hoverinfo="text",
                marker={
                    "size": sizes,
                    "color": _NODE_COLORS.get(node_type, "#9CA3AF"),
                    "symbol": _NODE_SYMBOLS.get(node_type, "circle"),
                    "line": {"color": line_colors, "width": line_widths},
                },
            )
        )

    fig.update_layout(
        paper_bgcolor="#0B1120",
        plot_bgcolor="#111827",
        font={"color": "#E5E7EB"},
        margin={"l": 20, "r": 20, "t": 35, "b": 35},
        height=440,
        showlegend=True,
        legend={
            "orientation": "h",
            "yanchor": "bottom",
            "y": 1.02,
            "xanchor": "left",
            "x": 0,
            "bgcolor": "rgba(17, 24, 39, 0.85)",
        },
        xaxis={
            "showgrid": False,
            "zeroline": False,
            "showticklabels": False,
            "range": [-0.5, 3.5],
        },
        yaxis={
            "showgrid": False,
            "zeroline": False,
            "showticklabels": False,
        },
    )
    return fig
