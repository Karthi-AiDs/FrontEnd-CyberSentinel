"""
CyberSentinel Frontend — Dark Theme Styling & Chrome (Phase D02)

Consistent deep navy/charcoal styling with blue/cyan accents and clear
synthetic-simulation labeling for college mini-project review.
"""

from __future__ import annotations

import streamlit as st

from api_client import HealthStatus
from config import FrontendConfig


def inject_dark_theme_css() -> None:
    """Apply clean dark CyberSentinel card and badge styling."""
    st.markdown(
        """
        <style>
        .stApp {
            background-color: #0B1120;
            color: #E5E7EB;
        }
        .cs-badge {
            display: inline-block;
            padding: 0.22rem 0.65rem;
            border-radius: 999px;
            font-size: 0.78rem;
            font-weight: 600;
            letter-spacing: 0.03em;
            background-color: rgba(6, 182, 212, 0.14);
            color: #22D3EE;
            border: 1px solid rgba(6, 182, 212, 0.35);
            margin-bottom: 0.5rem;
        }
        .cs-card {
            background-color: #111827;
            border: 1px solid #1F2937;
            border-radius: 10px;
            padding: 1rem 1.15rem;
            margin-bottom: 0.85rem;
        }
        .cs-card-threat {
            background-color: #111827;
            border: 1px solid rgba(239, 68, 68, 0.45);
            border-left: 4px solid #EF4444;
            border-radius: 10px;
            padding: 1rem 1.15rem;
            margin-bottom: 0.85rem;
        }
        .cs-card-safe {
            background-color: #111827;
            border: 1px solid rgba(16, 185, 129, 0.45);
            border-left: 4px solid #10B981;
            border-radius: 10px;
            padding: 1rem 1.15rem;
            margin-bottom: 0.85rem;
        }
        .cs-muted {
            color: #9CA3AF;
            font-size: 0.9rem;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def render_page_header(title: str, subtitle: str) -> None:
    """Render a consistent header with the Controlled Synthetic Simulation badge."""
    st.markdown(
        '<div class="cs-badge">Controlled Synthetic Simulation · Localhost Only</div>',
        unsafe_allow_html=True,
    )
    st.title(title)
    st.caption(subtitle)


def render_sidebar_status(health: HealthStatus, config: FrontendConfig) -> None:
    """Render local backend readiness and configuration status without exposing secrets."""
    with st.sidebar:
        st.markdown("### CyberSentinel")
        st.caption("Runtime Detection & Selective Containment")
        st.divider()
        st.markdown("**Local Backend Status**")
        if health.healthy:
            st.success(f"Connected ({health.service} v{health.version})")
        else:
            st.error("Backend Unavailable")
            if health.detail:
                st.caption(health.detail)
        st.caption(f"Endpoint: `{config.api_base_url}`")
        if config.has_api_key:
            st.caption("Operator API Key: Configured")
        else:
            st.warning("Operator API Key: Not configured")
        st.divider()
        st.caption("Advisory-only simulation. No live agents or cloud systems monitored.")
