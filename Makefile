# RHOAI Agent Security Demo - developer tasks
PYTHON ?= python3
VENV   ?= .venv
PY     := $(VENV)/bin/python
PIP    := $(VENV)/bin/pip

# Container images / OpenShift
CONTAINER_CLI  ?= podman
IMAGE_REGISTRY ?= ghcr.io/nelsonlombopaez-code
IMAGE_TAG      ?= latest
BACKEND_IMAGE  := $(IMAGE_REGISTRY)/agent-security-backend:$(IMAGE_TAG)
UI_IMAGE       := $(IMAGE_REGISTRY)/agent-security-ui:$(IMAGE_TAG)
KUSTOMIZE_DIR  := deploy/kustomize
NEMO_OVERLAY   := deploy/overlays/nemo

.PHONY: help install test-llm seed test-rag run-backend run-ui test-level0 test-levels-1-2 test-level3 redteam \
        test-deploy test-soc test-nemo test-llm07 build-images push-images deploy undeploy deploy-nemo undeploy-nemo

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
	@echo "  test-deploy  Validate Containerfiles + Kustomize manifests (offline)"
	@echo "  test-soc     SOC telemetry, HTML audit report and UI helpers (offline)"
	@echo "  build-images Build backend/UI images with $(CONTAINER_CLI) (IMAGE_REGISTRY=$(IMAGE_REGISTRY))"
	@echo "  push-images  Push both images to IMAGE_REGISTRY"
	@echo "  deploy       Apply the secret + kustomize to the current OpenShift project"
	@echo "  undeploy     Remove the demo from the current OpenShift project"
	@echo "  test-nemo    NeMo Guardrails adapter + fallback tests with a mocked checks API (offline)"
	@echo "  test-llm07   P8 System Prompt Leakage (LLM07) + Live Judge Challenge (offline)"
	@echo "  deploy-nemo  Like deploy, plus NeMo Guardrails (TrustyAI Operator) as guardrail engine"
	@echo "  undeploy-nemo Remove the demo deployed with deploy-nemo"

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

test-deploy:
	$(PY) -m pytest tests/test_deploy_manifests.py -v

# ------------------------------ OpenShift ---------------------------------- #
build-images:
	$(CONTAINER_CLI) build --platform linux/amd64 -f deploy/Containerfile.backend -t $(BACKEND_IMAGE) .
	$(CONTAINER_CLI) build --platform linux/amd64 -f deploy/Containerfile.ui -t $(UI_IMAGE) .

push-images:
	$(CONTAINER_CLI) push $(BACKEND_IMAGE)
	$(CONTAINER_CLI) push $(UI_IMAGE)

deploy:
	@test -f $(KUSTOMIZE_DIR)/secret.yaml || (echo "ERROR: $(KUSTOMIZE_DIR)/secret.yaml not found. Run: cp $(KUSTOMIZE_DIR)/secret.example.yaml $(KUSTOMIZE_DIR)/secret.yaml and edit it." && exit 1)
	oc apply -f $(KUSTOMIZE_DIR)/secret.yaml
	oc apply -k $(KUSTOMIZE_DIR)/
	@echo "UI route: https://$$(oc get route agent-ui -o jsonpath='{.spec.host}')"

undeploy:
	oc delete -k $(KUSTOMIZE_DIR)/ --ignore-not-found
	oc delete secret llm-endpoint --ignore-not-found

test-soc:
	$(PY) -m pytest tests/test_soc_and_report.py tests/test_ui_components.py -v

test-nemo:
	$(PY) -m pytest tests/test_nemo_guardrails.py -v

test-llm07:
	$(PY) -m pytest tests/test_llm07_and_judge.py -v

# NeMo Guardrails variant (requires the TrustyAI Operator in OpenShift AI).
deploy-nemo:
	@test -f $(KUSTOMIZE_DIR)/secret.yaml || (echo "ERROR: $(KUSTOMIZE_DIR)/secret.yaml not found. Run: cp $(KUSTOMIZE_DIR)/secret.example.yaml $(KUSTOMIZE_DIR)/secret.yaml and edit it." && exit 1)
	oc apply -f $(KUSTOMIZE_DIR)/secret.yaml
	oc apply -k $(NEMO_OVERLAY)/
	@echo "UI route: https://$$(oc get route agent-ui -o jsonpath='{.spec.host}')"

undeploy-nemo:
	oc delete -k $(NEMO_OVERLAY)/ --ignore-not-found
	oc delete secret llm-endpoint --ignore-not-found
