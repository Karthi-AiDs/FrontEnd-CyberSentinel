"""
CyberSentinel Frontend — D01 Response Parsing & Metric Helpers (Phase D02)

Pure, testable helpers for extracting metrics, evidence rows, plain-English
explanations, and advisory containment summaries from D01 API responses.
"""

from __future__ import annotations

from typing import Any


def summarize_simulation_metrics(result: dict[str, Any]) -> dict[str, Any]:
    """Extract top-level simulation metrics from a D01 DemoScenarioRunResponse."""
    suspicious = bool(result.get("suspicious_behavior_detected", False))
    return {
        "scenario_id": str(result.get("scenario_id", "UNKNOWN")),
        "title": str(result.get("title", result.get("scenario_id", "Unknown Scenario"))),
        "description": str(result.get("description", "")),
        "events_count": int(result.get("events_count", 0)),
        "denied_actions_count": int(result.get("denied_actions_count", 0)),
        "signals_count": int(result.get("signals_count", 0)),
        "suspicious_behavior_detected": suspicious,
        "threat_status_label": "Threat Detected" if suspicious else "No Threat Detected",
        "primary_source_id": result.get("primary_source_id"),
        "triggered_rule_ids": list(result.get("triggered_rule_ids") or []),
        "risk_level": result.get("risk_level"),
        "risk_score": result.get("risk_score"),
        "incidents_count": int(result.get("incidents_count", 0)),
        "synthetic_only": bool(result.get("synthetic_only", True)),
        "persisted_to_db": bool(result.get("persisted_to_db", False)),
    }


def build_evidence_rows(result: dict[str, Any]) -> list[dict[str, str]]:
    """Convert key_evidence items into clean flat rows for Streamlit tables."""
    rows: list[dict[str, str]] = []
    for item in result.get("key_evidence") or []:
        if not isinstance(item, dict):
            continue
        rows.append(
            {
                "Kind": str(item.get("kind", "")),
                "Rule": str(item.get("rule_id", "")),
                "Severity": str(item.get("severity") or "N/A"),
                "Source": str(item.get("source_id") or "N/A"),
                "Target": str(item.get("target_id") or "N/A"),
                "Summary": str(item.get("title") or item.get("description") or ""),
                "Details": str(item.get("description") or ""),
            }
        )
    return rows


def build_plain_english_explanation(result: dict[str, Any]) -> str:
    """Generate a concise plain-English summary strictly from returned API fields."""
    metrics = summarize_simulation_metrics(result)
    if not metrics["suspicious_behavior_detected"]:
        return (
            f"Scenario {metrics['scenario_id']} executed {metrics['events_count']} synthetic events "
            "with 0 policy denials and 0 detection signals. No suspicious activity was detected."
        )

    source = metrics["primary_source_id"] or "an unattributed source"
    rules = ", ".join(metrics["triggered_rule_ids"]) or "policy controls"
    risk_part = ""
    if metrics["risk_level"] is not None and metrics["risk_score"] is not None:
        risk_part = f" Risk was assessed as {metrics['risk_level']} ({metrics['risk_score']}/100)."
    return (
        f"Scenario {metrics['scenario_id']} processed {metrics['events_count']} synthetic events, "
        f"resulting in {metrics['denied_actions_count']} denied action(s) and "
        f"{metrics['signals_count']} detection signal(s) primarily linked to {source} "
        f"(triggered rules: {rules}).{risk_part}"
    )


def extract_containment_view(result: dict[str, Any]) -> dict[str, Any]:
    """Parse containment and preservation fields safely without fabricating missing data."""
    containment = result.get("containment")
    if not isinstance(containment, dict):
        return {
            "has_containment": False,
            "requires_approval": True,
            "is_executed": False,
            "recommendations": [],
            "preserved_healthy_nodes": list(result.get("preserved_healthy_nodes") or []),
            "summary": "",
        }

    # Preserve strict advisory-only invariants from backend contract
    requires_approval = bool(containment.get("requires_approval", True))
    is_executed = bool(containment.get("is_executed", False))
    recs = [r for r in (containment.get("recommendations") or []) if isinstance(r, dict)]
    preserved = list(
        containment.get("preserved_healthy_nodes")
        or result.get("preserved_healthy_nodes")
        or []
    )
    return {
        "has_containment": True,
        "plan_id": str(containment.get("plan_id", "")),
        "source_id": str(containment.get("source_id", "")),
        "status": str(containment.get("status", "")),
        "primary_action": containment.get("primary_action"),
        "summary": str(containment.get("summary", "")),
        "projected_risk_reduction": containment.get("projected_risk_reduction"),
        "projected_exposure_reduction_pct": containment.get(
            "projected_exposure_reduction_pct"
        ),
        "requires_approval": requires_approval,
        "is_executed": is_executed,
        "recommendations": recs,
        "preserved_healthy_nodes": preserved,
    }
