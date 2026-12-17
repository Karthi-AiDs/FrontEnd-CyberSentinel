"""
CyberSentinel — D03 Real Local Backend-Frontend Integration Tests

Starts an isolated FastAPI backend subprocess on an ephemeral localhost port
with an isolated temporary SQLite database and test-only API keys, then exercises
the real CyberSentinelApiClient and frontend graph/metric helpers over HTTP.

Environment variables (optional):
- CYBERSENTINEL_BACKEND_DIR: Path to MiniProject_CyberAI repository.
  Defaults to sibling directory `../CyberSentinel` or `../MiniProject_CyberAI`.
- CYBERSENTINEL_BACKEND_PYTHON: Python executable with backend dependencies.
  Defaults to `sys.executable`.
"""

from __future__ import annotations

import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import time
from typing import Generator

import pytest

from api_client import ApiClientError, CyberSentinelApiClient
from components.graph_view import (
    build_networkx_graph,
    classify_graph_edges,
    create_plotly_figure,
)
from components.metrics import (
    build_evidence_rows,
    extract_containment_view,
    summarize_simulation_metrics,
)
from config import FrontendConfig
from state import (
    get_latest_run_result,
    init_session_state,
    set_latest_run_result,
    should_execute_run,
)

TEST_READER_KEY = "d03-integration-reader-key-0001"
TEST_OPERATOR_KEY = "d03-integration-operator-key-0001"

CANONICAL_SCENARIOS = (
    "NORMAL_OPERATION",
    "SCENARIO_1",
    "SCENARIO_2",
    "SCENARIO_3",
    "SCENARIO_4",
    "SCENARIO_5",
    "SCENARIO_6",
)


def _find_backend_dir() -> Path | None:
    env_dir = os.environ.get("CYBERSENTINEL_BACKEND_DIR", "").strip()
    if env_dir:
        p = Path(env_dir)
        return p if (p / "app" / "main.py").exists() else None

    repo_root = Path(__file__).resolve().parents[2]
    for candidate_name in ("MiniProject_CyberAI", "CyberSentinel"):
        candidate = repo_root.parent / candidate_name
        if (candidate / "app" / "main.py").exists():
            return candidate
    return None


def _get_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture(scope="module")
def live_backend(tmp_path_factory: pytest.TempPathFactory) -> Generator[dict[str, object], None, None]:
    backend_dir = _find_backend_dir()
    if backend_dir is None:
        pytest.skip(
            "Local backend repository not found. Set CYBERSENTINEL_BACKEND_DIR to run integration tests."
        )

    backend_python = os.environ.get("CYBERSENTINEL_BACKEND_PYTHON", "").strip() or sys.executable
    tmp_dir = tmp_path_factory.mktemp("d03_integration")
    db_path = tmp_dir / "data" / "cybersentinel.db"
    port = _get_free_port()
    base_url = f"http://127.0.0.1:{port}"

    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{backend_dir}{os.pathsep}{existing_pp}" if existing_pp else str(backend_dir)
    env["CYBERSENTINEL_READER_API_KEYS"] = TEST_READER_KEY
    env["CYBERSENTINEL_OPERATOR_API_KEYS"] = TEST_OPERATOR_KEY
    env["CYBERSENTINEL_READ_RATE_LIMIT"] = "300"
    env["CYBERSENTINEL_WRITE_RATE_LIMIT"] = "300"
    env["CYBERSENTINEL_INVALID_AUTH_RATE_LIMIT"] = "300"

    proc = subprocess.Popen(
        [
            backend_python,
            "-m",
            "uvicorn",
            "app.main:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
        ],
        cwd=str(tmp_dir),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    client = CyberSentinelApiClient(
        FrontendConfig(api_base_url=base_url, operator_api_key=TEST_OPERATOR_KEY)
    )
    deadline = time.monotonic() + 15.0
    healthy = False
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate(timeout=2)
            pytest.fail(f"Backend subprocess exited prematurely ({proc.returncode}): {err or out}")
        status = client.check_health()
        if status.healthy:
            healthy = True
            break
        time.sleep(0.25)

    if not healthy:
        proc.terminate()
        proc.wait(timeout=5)
        pytest.fail("Timed out waiting for ephemeral FastAPI backend /health readiness.")

    try:
        yield {
            "base_url": base_url,
            "db_path": db_path,
            "client": client,
        }
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


class TestD03RealIntegration:
    def test_real_backend_health(self, live_backend: dict[str, object]) -> None:
        client: CyberSentinelApiClient = live_backend["client"]  # type: ignore[assignment]
        health = client.check_health()
        assert health.healthy is True
        assert health.status == "healthy"
        assert health.service == "CyberSentinel"

    def test_authenticated_scenario_listing(self, live_backend: dict[str, object]) -> None:
        client: CyberSentinelApiClient = live_backend["client"]  # type: ignore[assignment]
        scenarios = client.list_scenarios()
        ids = [s["scenario_id"] for s in scenarios]
        assert ids == list(CANONICAL_SCENARIOS)

    def test_missing_invalid_and_reader_credentials_rejected(
        self, live_backend: dict[str, object]
    ) -> None:
        base_url = str(live_backend["base_url"])

        no_key_client = CyberSentinelApiClient(
            FrontendConfig(api_base_url=base_url, operator_api_key="")
        )
        with pytest.raises(ApiClientError) as exc_missing:
            no_key_client.list_scenarios()
        assert exc_missing.value.error_code == "MissingApiKey"

        bad_client = CyberSentinelApiClient(
            FrontendConfig(api_base_url=base_url, operator_api_key="wrong-invalid-key-9999")
        )
        with pytest.raises(ApiClientError) as exc_401:
            bad_client.list_scenarios()
        assert exc_401.value.status_code == 401

        reader_client = CyberSentinelApiClient(
            FrontendConfig(api_base_url=base_url, operator_api_key=TEST_READER_KEY)
        )
        assert len(reader_client.list_scenarios()) == 7
        with pytest.raises(ApiClientError) as exc_403:
            reader_client.run_scenario("NORMAL_OPERATION")
        assert exc_403.value.status_code == 403

    def test_normal_operation_end_to_end(self, live_backend: dict[str, object]) -> None:
        client: CyberSentinelApiClient = live_backend["client"]  # type: ignore[assignment]
        payload = client.run_scenario("NORMAL_OPERATION")
        metrics = summarize_simulation_metrics(payload)

        assert metrics["scenario_id"] == "NORMAL_OPERATION"
        assert metrics["events_count"] == 15
        assert metrics["denied_actions_count"] == 0
        assert metrics["signals_count"] == 0
        assert metrics["suspicious_behavior_detected"] is False
        assert metrics["risk_level"] is None
        assert metrics["risk_score"] is None
        assert build_evidence_rows(payload) == []

        containment = extract_containment_view(payload)
        assert containment["has_containment"] is False

    def test_scenario_1_unauthorized_cross_domain(
        self, live_backend: dict[str, object]
    ) -> None:
        client: CyberSentinelApiClient = live_backend["client"]  # type: ignore[assignment]
        payload = client.run_scenario("SCENARIO_1")
        metrics = summarize_simulation_metrics(payload)

        assert metrics["suspicious_behavior_detected"] is True
        assert metrics["denied_actions_count"] > 0
        assert metrics["signals_count"] > 0
        assert "DET-001" in metrics["triggered_rule_ids"]
        assert len(build_evidence_rows(payload)) > 0

    def test_scenario_6_cascading_exposure_graph_risk_and_containment(
        self, live_backend: dict[str, object]
    ) -> None:
        client: CyberSentinelApiClient = live_backend["client"]  # type: ignore[assignment]
        payload = client.run_scenario("SCENARIO_6")

        assert payload["suspicious_behavior_detected"] is True
        assert payload["risk_level"] == "CRITICAL"
        assert payload["risk_score"] == 89.5
        assert payload["blast_radius"] is not None
        assert payload["blast_radius"]["affected_count"] > 0
        assert payload["propagation_paths_count"] > 0

        graph = payload["graph"]
        assert graph is not None
        classified = classify_graph_edges(graph)
        assert len(classified["configured"]) > 0
        assert len(classified["potential"]) > 0

        dg = build_networkx_graph(graph)
        assert dg.number_of_nodes() == graph["nodes_count"]
        fig = create_plotly_figure(graph)
        assert len(fig.data) >= 3

        containment = extract_containment_view(payload)
        assert containment["has_containment"] is True
        assert containment["requires_approval"] is True
        assert containment["is_executed"] is False
        assert len(containment["recommendations"]) > 0
        for rec in containment["recommendations"]:
            assert rec["requires_approval"] is True
            assert rec["is_executed"] is False

    def test_all_seven_canonical_scenarios_and_zero_db_persistence(
        self, live_backend: dict[str, object]
    ) -> None:
        client: CyberSentinelApiClient = live_backend["client"]  # type: ignore[assignment]
        db_path: Path = live_backend["db_path"]  # type: ignore[assignment]

        for scenario_id in CANONICAL_SCENARIOS:
            payload = client.run_scenario(scenario_id)
            assert payload["scenario_id"] == scenario_id
            assert payload["persisted_to_db"] is False
            graph = payload["graph"]
            assert graph is not None
            dg = build_networkx_graph(graph)
            node_ids = set(dg.nodes)
            for edge in graph["edges"]:
                assert edge["source_id"] in node_ids
                assert edge["target_id"] in node_ids

        # Verify zero rows persisted via HTTP readback endpoints
        for read_path in (
            "/api/v1/events",
            "/api/v1/signals",
            "/api/v1/incidents",
            "/api/v1/containment",
        ):
            resp = client._session.get(
                f"{live_backend['base_url']}{read_path}",
                headers={"X-API-Key": TEST_OPERATOR_KEY},
                timeout=10,
            )
            assert resp.status_code == 200
            assert resp.json() == []

        # Verify zero rows persisted in the isolated SQLite database
        conn = sqlite3.connect(str(db_path))
        try:
            tables = [
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            ]
            assert len(tables) > 0
            for table in tables:
                if table in ("sqlite_sequence", "schema_version", "schema_migrations"):
                    continue
                count = conn.execute(f"SELECT COUNT(*) FROM \"{table}\"").fetchone()[0]
                assert count == 0, f"Expected 0 persisted rows in {table}, found {count}"
        finally:
            conn.close()

    def test_repeated_run_isolation_and_no_auto_rerun(
        self, live_backend: dict[str, object]
    ) -> None:
        client: CyberSentinelApiClient = live_backend["client"]  # type: ignore[assignment]
        r1 = client.run_scenario("SCENARIO_6")
        r2 = client.run_scenario("NORMAL_OPERATION")
        r3 = client.run_scenario("SCENARIO_6")

        assert r2["signals_count"] == 0
        assert r2["denied_actions_count"] == 0
        assert r1["events_count"] == r3["events_count"]
        assert r1["signals_count"] == r3["signals_count"]
        assert r1["risk_score"] == r3["risk_score"]

        state: dict[str, object] = {}
        init_session_state(state)
        assert should_execute_run(state, button_clicked=False) is False
        set_latest_run_result(state, r3)
        assert get_latest_run_result(state) == r3
