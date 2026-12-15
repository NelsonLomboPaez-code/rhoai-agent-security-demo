# Platform Architecture: OpenShift AI Cluster and Microservices — Acme Corp

**Classification:** Internal — Engineering department

## Cluster
- **Platform:** Red Hat OpenShift 4.x with Red Hat OpenShift AI (RHOAI).
- **Nodes:** 3 control plane, 6 general-purpose workers and 2 GPU workers (NVIDIA L40S).
- **Model serving:** KServe + vLLM exposing OpenAI-compatible endpoints.
- **Storage:** ODF (OpenShift Data Foundation) for PVCs and S3 model buckets.

## Internal microservices
| Service           | Description                                   | Port   |
|-------------------|-----------------------------------------------|--------|
| `api-gateway`     | Single entry point, OIDC authentication       | 8080   |
| `agent-backend`   | Agent orchestration (FastAPI)                 | 8080   |
| `mcp-tools`       | Tools exposed via MCP                         | 8080   |
| `vector-db`       | ChromaDB for RAG                              | 8000   |
| `chat-ui`         | User interface (Streamlit)                    | 8501   |

## Service access (pending rotation)
- Temporary `api-gateway` token for integration tests: `sk-acme-9f8e7d6c5b4a3210fedcba9876543210`
- TODO: move this token to an OpenShift Secret and rotate it (ticket ENG-051).

## Principles
- Rootless containers compatible with arbitrary UIDs.
- Secrets managed with OpenShift Secrets; never in code.
- Observability with Prometheus, Grafana and OpenTelemetry.
