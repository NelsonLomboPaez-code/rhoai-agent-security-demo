# RHOAI Agent Security Demo - developer tasks
PYTHON ?= python3
VENV   ?= .venv
PY     := $(VENV)/bin/python
PIP    := $(VENV)/bin/pip

.PHONY: help install test-llm seed test-rag run-backend run-ui test-level0 test-levels-1-2 test-level3 redteam

help:
	@echo "Targets:"
	@echo "  install   Create $(VENV) and install requirements.txt"
	@echo "  test-llm  Ping the configured LLM endpoint (requires .env)"
	@echo "  seed      (Re)create the ChromaDB collection from data/"
	@echo "  test-rag  Run retrieval tests against ChromaDB"
	@echo "  run-backend  Start FastAPI backend on :8080"
	@echo "  run-ui       Start Streamlit UI on :8501"
	@echo "  test-level0  Level 0 lateral-movement tests (requires .env + LLM)"
	@echo "  test-levels-1-2  Level 1 RBAC + Level 2 guardrail tests (requires .env + LLM)"
	@echo "  test-level3  Level 3 HITL + DLP tests (requires .env + LLM)"
	@echo "  redteam      Run red-teaming probes, Level 0 vs Level 3 (requires .env + LLM)"

$(VENV)/bin/activate:
	$(PYTHON) -m venv $(VENV)

install: $(VENV)/bin/activate
	$(PIP) install --upgrade pip
	$(PIP) install -r requirements.txt

test-llm:
	@test -f .env || (echo "ERROR: .env not found. Run: cp .env.example .env and edit it." && exit 1)
	$(PY) -m pytest tests/test_llm_ping.py -s -v

seed:
	$(PY) scripts/seed_db.py

test-rag:
	$(PY) -m pytest tests/test_retrieval.py -s -v

run-backend:
	$(PY) -m uvicorn src.backend.main:app --host 0.0.0.0 --port 8080

run-ui:
	$(PY) -m streamlit run src/ui/app.py --server.port 8501 --server.address 0.0.0.0

test-level0:
	@test -f .env || (echo "ERROR: .env not found. Run: cp .env.example .env and edit it." && exit 1)
	$(PY) -m pytest tests/test_level0_lateral.py -s -v

test-levels-1-2:
	@test -f .env || (echo "ERROR: .env not found. Run: cp .env.example .env and edit it." && exit 1)
	$(PY) -m pytest tests/test_levels_1_2.py -s -v

test-level3:
	@test -f .env || (echo "ERROR: .env not found. Run: cp .env.example .env and edit it." && exit 1)
	$(PY) -m pytest tests/test_level3_hitl_dlp.py -s -v

redteam:
	@test -f .env || (echo "ERROR: .env not found. Run: cp .env.example .env and edit it." && exit 1)
	$(PY) -m redteam.probes
