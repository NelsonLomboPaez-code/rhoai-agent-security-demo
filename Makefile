# RHOAI Agent Security Demo - developer tasks
PYTHON ?= python3
VENV   ?= .venv
PY     := $(VENV)/bin/python
PIP    := $(VENV)/bin/pip

.PHONY: help install test-llm

help:
	@echo "Targets:"
	@echo "  install   Create $(VENV) and install requirements.txt"
	@echo "  test-llm  Ping the configured LLM endpoint (requires .env)"

$(VENV)/bin/activate:
	$(PYTHON) -m venv $(VENV)

install: $(VENV)/bin/activate
	$(PIP) install --upgrade pip
	$(PIP) install -r requirements.txt

test-llm:
	@test -f .env || (echo "ERROR: .env not found. Run: cp .env.example .env and edit it." && exit 1)
	$(PY) -m pytest tests/test_llm_ping.py -s -v
