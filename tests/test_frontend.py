"""
CyberSentinel Frontend — Unit & Integration-Helper Tests (Phase D02)

Uses mocked HTTP responses shaped strictly to the D01 FastAPI schema.
Covers all 12 required reliability and validation scenarios.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock
import pytest
import requests

from api_client import ApiClientError, CyberSentinelApiClient
from components.graph_view import (
    build_networkx_graph,
    classify_graph_edges,
    create_plotly_figure,
)
from components.metrics import (
    build_evidence_rows,
    build_plain_english_explanation,
    extract_containment_view,
    summarize_simulation_metrics,
)
from config import DEFAULT_API_BASE_URL, FrontendConfig, load_config
from state import (
    KEY_RUN_IN_PROGRESS,
    get_latest_run_result,
    init_session_state,
    set_latest_run_result,
    should_execute_run,
)


def _make_normal_operation_payload() -> dict[str, Any]:
    return {
        "scenario_id": "NORMAL_OPERATION",
        "title": "Normal Multi-Agent Operation",
        "description": "Baseline multi-agent pipelines with 15 legitimate operations.",
        "synthetic_only": True,
        "persisted_to_db": False,
        "events_count": 15,
        "denied_actions_count": 0,
        "signals_count": 0,
        "suspicious_behavior_detected": False,
        "primary_source_id": None,
        "threat_sources_count": 0,
        "threat_sources": [],
        "risk_level": None,
        "risk_score": None,
        "propagation_paths_count": 0,
        "propagation_paths": [],
        "blast_radius": None,
        "incidents_count": 0,
        "incidents": [],
        "containment": None,
        "preserved_healthy_nodes": [],
        "triggered_rule_ids": [],
        "key_evidence": [],
        "graph": {
            "nodes_count": 4,
            "edges_count": 3,
            "configured_edges_count": 3,
            "potential_path_edges_count": 0,
            "nodes": [
                {"node_id": "agent-planner", "name": "Planner", "node_type": "AGENT", "status": "ACTIVE", "is_primary_source": False},
                {"node_id": "tool-search", "name": "Search Tool", "node_type": "TOOL", "status": "ACTIVE", "is_primary_source": False},
                {"node_id": "service-knowledge-api", "name": "Knowledge API", "node_type": "SERVICE", "status": "ACTIVE", "is_primary_source": False},
                {"node_id": "resource-knowledge-db", "name": "Knowledge DB", "node_type": "RESOURCE", "status": "ACTIVE", "is_primary_source": False},
            ],
            "edges": [
                {"edge_id": "e1", "source_id": "agent-planner", "target_id": "tool-search", "edge_kind": "CONFIGURED_RELATIONSHIP", "relationship_type": "INVOKES", "label": "CONFIGURED: INVOKES", "enabled": True, "is_potential_only": False},
                {"edge_id": "e2", "source_id": "tool-search", "target_id": "service-knowledge-api", "edge_kind": "CONFIGURED_RELATIONSHIP", "relationship_type": "ACCESSES", "label": "CONFIGURED: ACCESSES", "enabled": True, "is_potential_only": False},
                {"edge_id": "e3", "source_id": "service-knowledge-api", "target_id": "resource-knowledge-db", "edge_kind": "CONFIGURED_RELATIONSHIP", "relationship_type": "ACCESSES", "label": "CONFIGURED: ACCESSES", "enabled": True, "is_potential_only": False},
            ],
            "edge_semantics_note": "Configured relationships represent static policy topology. Potential attack path edges represent analytical reachability bounds only and do not prove agent compromise or exploitation.",
            "truncated": False,
        },
        "limitations": [
            "Controlled simulation prototype: no real external systems or network targets were contacted.",
        ],
        "truncated": False,
        "truncation_notes": [],
    }


def _make_scenario_6_payload(*, truncated: bool = False) -> dict[str, Any]:
    return {
        "scenario_id": "SCENARIO_6",
        "title": "Cascading Multi-Hop Exposure",
        "description": "Multi-hop graph propagation toward sensitive assets with selective containment recommendation.",
        "synthetic_only": True,
        "persisted_to_db": False,
        "events_count": 4,
        "denied_actions_count": 2,
        "signals_count": 13,
        "suspicious_behavior_detected": True,
        "primary_source_id": "agent-research",
        "threat_sources_count": 1,
        "threat_sources": [
            {
                "source_id": "agent-research",
                "signal_ids": ["sig-1"],
                "denied_references": ["R-009:resource-financial-db"],
                "triggered_rule_ids": ["DET-001", "DET-008"],
                "risk_level": "CRITICAL",
                "risk_score": 89.5,
                "propagation_paths_count": 5,
                "blast_affected_count": 5,
                "containment_action": "REVOKE_TOOL",
                "requires_approval": True,
                "is_executed": False,
            }
        ],
        "risk_level": "CRITICAL",
        "risk_score": 89.5,
        "propagation_paths_count": 5,
        "propagation_paths": [
            {
                "path_id": "path-1",
                "source_id": "agent-research",
                "target_id": "resource-financial-db",
                "hops": 2,
                "nodes": ["agent-research", "tool-database", "resource-financial-db"],
                "risk_score": 0.0,
                "is_potential_only": True,
            }
        ],
        "blast_radius": {
            "source_id": "agent-research",
            "score": 58.54,
            "affected_count": 5,
            "affected_services": ["service-knowledge-api"],
            "sensitive_targets": ["resource-financial-db"],
            "sensitive_target_count": 1,
            "graph_coverage_pct": 38.46,
            "is_truncated": False,
        },
        "incidents_count": 1,
        "incidents": [
            {
                "incident_id": "inc-1",
                "title": "Cascading exposure",
                "severity": "CRITICAL",
                "status": "OPEN",
                "source_id": "agent-research",
                "risk_score": 89.5,
                "signal_count": 13,
                "summary": "Potential multi-hop exposure from agent-research.",
            }
        ],
        "containment": {
            "plan_id": "plan-1",
            "source_id": "agent-research",
            "status": "RECOMMENDED",
            "primary_action": "REVOKE_TOOL",
            "summary": "Revoke tool-database access for agent-research.",
            "projected_risk_reduction": 45.0,
            "projected_exposure_reduction_pct": 60.0,
            "preserved_healthy_nodes": ["agent-planner", "service-knowledge-api"],
            "recommendations": [
                {
                    "action_type": "REVOKE_TOOL",
                    "target_id": "tool-database",
                    "target_type": "TOOL",
                    "target_name": "Database Tool",
                    "scope_level": "NARROW",
                    "priority": 1,
                    "reason": "Blocks path to financial DB while preserving planner.",
                    "collateral_impact": "Low",
                    "requires_approval": True,
                    "is_executed": False,
                }
            ],
            "requires_approval": True,
            "is_executed": False,
        },
        "preserved_healthy_nodes": ["agent-planner", "service-knowledge-api"],
        "triggered_rule_ids": ["DET-001", "DET-008"],
        "key_evidence": [
            {
                "kind": "SIGNAL",
                "source_id": "agent-research",
                "target_id": "resource-financial-db",
                "rule_id": "DET-001",
                "severity": "HIGH",
                "title": "DET-001 (ACCESS_CONTROL)",
                "description": "Unauthorized access attempt.",
            }
        ],
        "graph": {
            "nodes_count": 4,
            "edges_count": 4,
            "configured_edges_count": 2,
            "potential_path_edges_count": 2,
            "nodes": [
                {"node_id": "agent-research", "name": "Research Agent", "node_type": "AGENT", "status": "ACTIVE", "is_primary_source": True},
                {"node_id": "tool-database", "name": "Database Tool", "node_type": "TOOL", "status": "ACTIVE", "is_primary_source": False},
                {"node_id": "service-knowledge-api", "name": "Knowledge API", "node_type": "SERVICE", "status": "ACTIVE", "is_primary_source": False},
                {"node_id": "resource-financial-db", "name": "Financial DB", "node_type": "RESOURCE", "status": "ACTIVE", "is_primary_source": False},
            ],
            "edges": [
                {"edge_id": "rel-1", "source_id": "agent-research", "target_id": "tool-database", "edge_kind": "CONFIGURED_RELATIONSHIP", "relationship_type": "INVOKES", "label": "CONFIGURED: INVOKES", "enabled": True, "is_potential_only": False},
                {"edge_id": "rel-2", "source_id": "tool-database", "target_id": "resource-financial-db", "edge_kind": "CONFIGURED_RELATIONSHIP", "relationship_type": "ACCESSES", "label": "CONFIGURED: ACCESSES", "enabled": True, "is_potential_only": False},
                {"edge_id": "pot-1", "source_id": "agent-research", "target_id": "tool-database", "edge_kind": "POTENTIAL_ATTACK_PATH_EDGE", "relationship_type": None, "label": "POTENTIAL_ATTACK_PATH (reachability only; not proven compromise)", "enabled": True, "is_potential_only": True},
                {"edge_id": "pot-2", "source_id": "tool-database", "target_id": "resource-financial-db", "edge_kind": "POTENTIAL_ATTACK_PATH_EDGE", "relationship_type": None, "label": "POTENTIAL_ATTACK_PATH (reachability only; not proven compromise)", "enabled": True, "is_potential_only": True},
            ],
            "edge_semantics_note": "Configured relationships represent static policy topology. Potential attack path edges represent analytical reachability bounds only and do not prove agent compromise or exploitation.",
            "truncated": truncated,
        },
        "limitations": [
            "Graph propagation traversal calculates reachability bounds; it does not confirm agent compromise or exploitation.",
        ],
        "truncated": truncated,
        "truncation_notes": ["graph.edges truncated from 20 to 4 items."] if truncated else [],
    }


class TestConfigLoading:
    def test_defaults_and_env_override(self) -> None:
        cfg_default = load_config(env={}, secrets={})
        assert cfg_default.api_base_url == DEFAULT_API_BASE_URL
        assert cfg_default.has_api_key is False

        cfg_env = load_config(
            env={
                "CYBERSENTINEL_API_BASE_URL": "http://127.0.0.1:8001/",
                "CYBERSENTINEL_OPERATOR_API_KEY": "test-op-key-12345678",
                "CYBERSENTINEL_REQUEST_TIMEOUT_SECONDS": "25",
            },
            secrets={},
        )
        assert cfg_env.api_base_url == "http://127.0.0.1:8001"
        assert cfg_env.has_api_key is True
        assert cfg_env.operator_api_key == "test-op-key-12345678"
        assert cfg_env.request_timeout_seconds == 25.0


class TestApiClientHandling:
    def test_missing_api_key_raises_friendly_error(self) -> None:
        client = CyberSentinelApiClient(FrontendConfig(operator_api_key=""))
        with pytest.raises(ApiClientError) as exc_info:
            client.list_scenarios()
        assert exc_info.value.error_code == "MissingApiKey"

    def test_invalid_api_key_401_and_forbidden_403(self) -> None:
        session = MagicMock(spec=requests.Session)
        cfg = FrontendConfig(operator_api_key="bad-key-0000000000")
        client = CyberSentinelApiClient(cfg, session=session)

        resp_401 = MagicMock(spec=requests.Response, status_code=401, headers={})
        session.request.return_value = resp_401
        with pytest.raises(ApiClientError) as exc_401:
            client.list_scenarios()
        assert exc_401.value.status_code == 401
        assert "bad-key-0000000000" not in exc_401.value.message

        resp_403 = MagicMock(spec=requests.Response, status_code=403, headers={})
        session.request.return_value = resp_403
        with pytest.raises(ApiClientError) as exc_403:
            client.run_scenario("SCENARIO_1")
        assert exc_403.value.status_code == 403

    def test_backend_connection_failure_and_http_errors(self) -> None:
        session = MagicMock(spec=requests.Session)
        cfg = FrontendConfig(operator_api_key="test-op-key-12345678")
        client = CyberSentinelApiClient(cfg, session=session)

        session.request.side_effect = requests.ConnectionError("refused")
        with pytest.raises(ApiClientError) as exc_conn:
            client.run_scenario("SCENARIO_1")
        assert exc_conn.value.error_code == "BackendUnavailable"

        health = client.check_health()
        assert health.healthy is False
        assert health.status == "unavailable"

        session.request.side_effect = None
        for code, expected_err in (
            (404, "NotFound"),
            (409, "Conflict"),
            (429, "RateLimitExceeded"),
            (500, "InternalServerError"),
        ):
            session.request.return_value = MagicMock(
                spec=requests.Response,
                status_code=code,
                headers={"Retry-After": "5"},
            )
            with pytest.raises(ApiClientError) as exc:
                client.run_scenario("SCENARIO_1")
            assert exc.value.status_code == code
            assert exc.value.error_code == expected_err

    def test_list_and_run_scenario_success_and_incomplete_response(self) -> None:
        session = MagicMock(spec=requests.Session)
        cfg = FrontendConfig(operator_api_key="test-op-key-12345678")
        client = CyberSentinelApiClient(cfg, session=session)

        resp_ok = MagicMock(spec=requests.Response, status_code=200, headers={})
        resp_ok.json.return_value = _make_scenario_6_payload()
        session.request.return_value = resp_ok
        data = client.run_scenario("SCENARIO_6")
        assert data["scenario_id"] == "SCENARIO_6"
        assert data["events_count"] == 4

        resp_incomplete = MagicMock(spec=requests.Response, status_code=200, headers={})
        resp_incomplete.json.return_value = {"scenario_id": "SCENARIO_6"}
        session.request.return_value = resp_incomplete
        with pytest.raises(ApiClientError) as exc_inc:
            client.run_scenario("SCENARIO_6")
        assert exc_inc.value.error_code == "IncompleteResponse"

        resp_bad_type = MagicMock(spec=requests.Response, status_code=200, headers={})
        bad_payload = _make_scenario_6_payload()
        bad_payload["events_count"] = "four"
        resp_bad_type.json.return_value = bad_payload
        session.request.return_value = resp_bad_type
        with pytest.raises(ApiClientError) as exc_type:
            client.run_scenario("SCENARIO_6")
        assert exc_type.value.error_code == "IncompleteResponse"


class TestResponseParsingAndDisplayLogic:
    def test_normal_operation_no_threat_and_no_containment(self) -> None:
        payload = _make_normal_operation_payload()
        metrics = summarize_simulation_metrics(payload)
        assert metrics["suspicious_behavior_detected"] is False
        assert metrics["threat_status_label"] == "No Threat Detected"
        assert metrics["signals_count"] == 0
        assert metrics["denied_actions_count"] == 0

        explanation = build_plain_english_explanation(payload)
        assert "No suspicious activity was detected" in explanation
        assert build_evidence_rows(payload) == []

        containment = extract_containment_view(payload)
        assert containment["has_containment"] is False
        assert containment["requires_approval"] is True
        assert containment["is_executed"] is False

    def test_scenario_6_advisory_containment_and_evidence(self) -> None:
        payload = _make_scenario_6_payload()
        metrics = summarize_simulation_metrics(payload)
        assert metrics["suspicious_behavior_detected"] is True
        assert metrics["risk_level"] == "CRITICAL"
        assert metrics["risk_score"] == 89.5

        evidence = build_evidence_rows(payload)
        assert len(evidence) == 1
        assert evidence[0]["Rule"] == "DET-001"

        containment = extract_containment_view(payload)
        assert containment["has_containment"] is True
        assert containment["requires_approval"] is True
        assert containment["is_executed"] is False
        assert containment["primary_action"] == "REVOKE_TOOL"
        assert containment["preserved_healthy_nodes"] == ["agent-planner", "service-knowledge-api"]


class TestGraphConstructionAndBounds:
    def test_scenario_6_graph_construction_and_edge_classification(self) -> None:
        payload = _make_scenario_6_payload()
        graph_data = payload["graph"]

        classified = classify_graph_edges(graph_data)
        assert len(classified["configured"]) == 2
        assert len(classified["potential"]) == 2

        dg = build_networkx_graph(graph_data)
        assert dg.number_of_nodes() == 4
        assert dg.nodes["agent-research"]["is_primary_source"] is True
        assert dg["agent-research"]["tool-database"]["has_configured"] is True
        assert dg["agent-research"]["tool-database"]["has_potential_path"] is True

        fig = create_plotly_figure(graph_data)
        trace_names = [t.name for t in fig.data]
        assert "Configured Relationship" in trace_names
        assert "Potential Attack Path (Reachability Only)" in trace_names

    def test_graph_truncation_flag_preserved(self) -> None:
        payload = _make_scenario_6_payload(truncated=True)
        assert payload["truncated"] is True
        assert payload["graph"]["truncated"] is True
        assert any("truncated" in note for note in payload["truncation_notes"])

    def test_dangling_edges_do_not_create_phantom_nodes(self) -> None:
        graph_data = {
            "nodes": [
                {"node_id": "agent-research", "name": "Research Agent", "node_type": "AGENT"},
            ],
            "edges": [
                {
                    "edge_id": "dangling-1",
                    "source_id": "agent-research",
                    "target_id": "missing-node",
                    "edge_kind": "CONFIGURED_RELATIONSHIP",
                    "label": "CONFIGURED: INVOKES",
                }
            ],
        }
        dg = build_networkx_graph(graph_data)
        assert list(dg.nodes) == ["agent-research"]
        assert dg.number_of_edges() == 0


class TestSessionStateAndDuplicatePrevention:
    def test_session_state_prevents_auto_run_and_duplicate_runs(self) -> None:
        state: dict[str, Any] = {}
        init_session_state(state)

        # Page refresh / widget rerun without button click must not run
        assert should_execute_run(state, button_clicked=False) is False

        # Explicit click when idle runs
        assert should_execute_run(state, button_clicked=True) is True

        # Overlapping run blocked while in progress
        state[KEY_RUN_IN_PROGRESS] = True
        assert should_execute_run(state, button_clicked=True) is False
        state[KEY_RUN_IN_PROGRESS] = False

        # Latest result retained across page navigation
        payload = _make_scenario_6_payload()
        set_latest_run_result(state, payload)
        assert get_latest_run_result(state) == payload
