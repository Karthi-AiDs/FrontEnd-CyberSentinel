# CyberSentinel — Local Mini-Project Frontend (Phase D02)

**Project Title:** A Graph-Based Framework for Runtime Detection and Selective Containment of Cascading Attacks in Multi-Agent Systems.

This is a lightweight, localhost-only three-page **Streamlit** demonstration interface for the CyberSentinel D01 simulation API (`Karthi-AiDs/MiniProject_CyberAI`, branch `feature/d01-local-demo-api`).

> **Scope Notice:** All runs execute controlled synthetic scenarios on localhost. No live agents, cloud infrastructure, or automatic containment actions are performed.

---

## Pages

1. **Attack Simulation** (`pages/1_Attack_Simulation.py`) — Select and run one of the 7 approved synthetic scenarios (`NORMAL_OPERATION`, `SCENARIO_1`–`SCENARIO_6`), view event/denial/signal counts, triggered rules, and key evidence.
2. **Attack Analysis** (`pages/2_Attack_Analysis.py`) — Interactive NetworkX + Plotly directed graph distinguishing `AGENT`, `TOOL`, `SERVICE`, and `RESOURCE` nodes as well as `CONFIGURED_RELATIONSHIP` vs. `POTENTIAL_ATTACK_PATH_EDGE` edges, plus risk and blast-radius summaries.
3. **Containment & Results** (`pages/3_Containment_Results.py`) — Advisory-only selective containment recommendations (`requires_approval=True`, `is_executed=False`), preserved healthy components, and correlated incidents.

---

## Local Setup & Startup

### 1. Start the Local Backend (`MiniProject_CyberAI`)

From the backend repository (`MiniProject_CyberAI` on branch `feature/d01-local-demo-api`):

```bash
# PowerShell example (set high-entropy local keys >= 16 chars; never commit real keys)
$env:CYBERSENTINEL_READER_API_KEYS = "<your-local-reader-key>"
$env:CYBERSENTINEL_OPERATOR_API_KEYS = "<your-local-operator-key>"

python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

### 2. Configure and Start the Streamlit Frontend (`FrontEnd-CyberSentinel`)

```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Set your local operator API key (must match CYBERSENTINEL_OPERATOR_API_KEYS on the backend)
$env:CYBERSENTINEL_OPERATOR_API_KEY = "<your-local-operator-key>"
# Optional if backend runs on a different local port:
# $env:CYBERSENTINEL_API_BASE_URL = "http://127.0.0.1:8000"

streamlit run app.py
```

Alternatively, you can place `CYBERSENTINEL_OPERATOR_API_KEY = "<your-local-operator-key>"` in `.streamlit/secrets.toml` (which is gitignored and never committed).

---

## Running Frontend Tests

### Unit Tests (Fast, Mocked D01 Fixtures)

```bash
pytest tests/test_frontend.py -q
```

### Real HTTP Integration Tests (Phase D03)

Integration tests in `tests/integration/test_d03_integration.py` launch an isolated ephemeral FastAPI `uvicorn` server on localhost with a temporary SQLite database and test-only API keys:

```bash
# Optional if the backend repository is not a sibling directory named MiniProject_CyberAI or CyberSentinel:
# $env:CYBERSENTINEL_BACKEND_DIR = "<path-to-MiniProject_CyberAI>"
# Optional if backend dependencies live in a separate Python environment:
# $env:CYBERSENTINEL_BACKEND_PYTHON = "<path-to-backend-python>"

pytest tests/integration -q
```
