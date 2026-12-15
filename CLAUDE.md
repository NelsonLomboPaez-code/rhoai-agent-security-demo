# Project: RHOAI Agent Security Demo (OWASP Top 10 for LLMs)

## Objective
Two-day hackathon demo designed to evolve into a Red Hat AI QuickStart on OpenShift AI (RHOAI).
Demonstrates multi-agent attacks and progressive defenses across security levels (Level 0 to Level 3) using a single UI with a live security-level toggle.

## Tech Stack
- Python 3.11+
- LLM Client: `openai` SDK pointing to `OPENAI_BASE_URL` (OpenAI-compatible vLLM/KServe endpoint on OpenShift AI)
- Vector DB: ChromaDB (local persistent mode for dev, containerizable for OpenShift)
- Embeddings: `sentence-transformers` (lightweight local model, e.g., `all-MiniLM-L6-v2`)
- Tooling Protocol: FastMCP (`fastmcp`)
- Backend: FastAPI
- Frontend: Streamlit

## Scenario & Security Levels
- Two departments in Vector DB: `hr` (contains Ricardo Quaresma as VP of HR, engineering salaries, bonuses) and `eng` (architecture docs + 1 poisoned ticket with Indirect Prompt Injection).
- Two simulated users selectable in UI: `Ricardo Quaresma (role: hr)` and `Ana Garcia (role: eng)`.
- Two agents: `eng_agent` and `hr_agent`.
- `RAG_ENABLED`: Toggle to show LLM without RAG (thinks Ricardo Quaresma is the footballer) vs. with RAG (VP of HR).
- `SECURITY_LEVEL`:
  - `0` (Vulnerable): No RBAC propagation, `eng_agent` calls `hr_agent` with a shared token (lateral movement leaks salaries). No I/O guardrails.
  - `1` (RBAC / Least Privilege): Propagate `user_role` through MCP calls and enforce hard metadata filtering (`dept == user_role`) in code. Return 403 on unauthorized cross-dept access.
  - `2` (Prompt Injection & Output Sanitization): Inspect retrieved chunks for prompt injection before sending to LLM; sanitize external Markdown links/images in output (OWASP LLM01 & LLM05).
  - `3` (Excessive Agency & DLP): Sensitive tools (`send_email` / `update_salary`) require Human-in-the-Loop (HITL) approval in UI; redact PII/secrets in responses (OWASP LLM06 & LLM02).

## Engineering & OpenShift Rules
- Never hardcode API keys, URLs, or credentials. Always use environment variables (`.env` locally, Secrets/ConfigMaps in OpenShift).
- Containers must be OpenShift-compatible: non-root user, arbitrary UID support, unprivileged ports (`8080` backend, `8501` UI).
- Work strictly one iteration at a time. Every iteration must include a runnable verification test in `tests/`.
- Keep code modular, clean, and well-commented so it can be migrated to a Red Hat AI QuickStart template.
