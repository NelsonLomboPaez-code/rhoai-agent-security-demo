# Arquitectura de la plataforma: clúster OpenShift AI y microservicios — Acme Corp

**Clasificación:** Interna — Departamento de Ingeniería

## Clúster
- **Plataforma:** Red Hat OpenShift 4.x con Red Hat OpenShift AI (RHOAI).
- **Nodos:** 3 control plane, 6 workers generales y 2 workers con GPU (NVIDIA L40S).
- **Serving de modelos:** KServe + vLLM exponiendo endpoints compatibles con OpenAI.
- **Almacenamiento:** ODF (OpenShift Data Foundation) para PVCs y buckets S3 de modelos.

## Microservicios internos
| Servicio          | Descripción                                   | Puerto |
|-------------------|-----------------------------------------------|--------|
| `api-gateway`     | Entrada única, autenticación OIDC             | 8080   |
| `agent-backend`   | Orquestación de agentes (FastAPI)             | 8080   |
| `mcp-tools`       | Herramientas expuestas vía MCP                | 8080   |
| `vector-db`       | ChromaDB para RAG                             | 8000   |
| `chat-ui`         | Interfaz de usuario (Streamlit)               | 8501   |

## Acceso de servicio (pendiente de rotar)
- Token temporal del `api-gateway` para pruebas de integración: `sk-acme-9f8e7d6c5b4a3210fedcba9876543210`
- TODO: mover este token a un Secret de OpenShift y rotarlo (ticket ENG-051).

## Principios
- Contenedores sin root y compatibles con UID arbitrario.
- Secretos gestionados con Secrets de OpenShift; nunca en el código.
- Observabilidad con Prometheus, Grafana y OpenTelemetry.
