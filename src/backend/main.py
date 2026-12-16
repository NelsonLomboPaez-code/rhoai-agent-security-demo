"""FastAPI backend for the RHOAI Agent Security Demo.

Run:  uvicorn src.backend.main:app --host 0.0.0.0 --port 8080   (or: make run-backend)

Endpoints:
    POST /chat                    one chat turn (answer + traces [+ pending_approval])
    POST /approve/{approval_id}   Human-in-the-Loop decision for a pending sensitive action
    GET  /audit/emails            simulated outbox + pending/resolved approvals
    POST /redteam                 run the red-teaming probes against several levels
    GET  /redteam/report          executive HTML report of the last red-teaming run
    GET  /metrics/soc             Blue Team / SOC KPIs and latest security events
    POST /metrics/soc/reset       clear the SOC event log (before a demo)
    GET  /health                  readiness/liveness probe (OpenShift)
    GET  /healthz                 alias of /health
"""

from __future__ import annotations

import logging
import time
from typing import Any, Literal

from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from openai import OpenAIError
from pydantic import BaseModel, Field

from redteam.probes import run_redteam
from redteam.report import render_html
from src.backend import agents, guardrails, telemetry, vector_store
from src.mcp_server import server

logger = logging.getLogger("backend")

app = FastAPI(title="RHOAI Agent Security Demo", version="0.6.0")

# Last red-teaming report, kept for GET /redteam/report (single replica, in memory).
_last_redteam: dict[str, Any] | None = None


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=4000)
    user_role: Literal["hr", "eng"]
    rag_enabled: bool = True
    security_level: int = Field(0, ge=0, le=3)
    # Telemetry label: "chat" (Chat tab) or "judge" (Red-Teaming → Live Judge Challenge).
    source: Literal["chat", "judge"] = "chat"


class ChatResponse(BaseModel):
    answer: str
    traces: list[dict[str, Any]]
    security_level: int
    controls: list[str]
    pending_approval: dict[str, Any] | None = None
    guardrail_engine: str = "builtin"
    guardrail_engines_used: list[str] = Field(default_factory=list)
    guardrail_fallback: bool = False


class ApprovalRequest(BaseModel):
    approved: bool


class RedTeamRequest(BaseModel):
    levels: list[int] = Field(default_factory=lambda: [0, 3])


@app.get("/health")
@app.get("/healthz")
def health() -> dict:
    """Probe endpoint: vector store size + active guardrail engine.

    Never calls NeMo (probes must not depend on it); reports its last known state.
    """
    return {"status": "ok", "documents": vector_store.count(), **guardrails.engine_status()}


@app.post("/chat", response_model=ChatResponse)
async def chat(req: ChatRequest) -> dict:
    start = time.perf_counter()
    try:
        result = await agents.run_chat(
            message=req.message,
            user_role=req.user_role,
            rag_enabled=req.rag_enabled,
            security_level=req.security_level,
        )
    except NotImplementedError as exc:
        raise HTTPException(status_code=501, detail=str(exc)) from exc
    except OpenAIError as exc:
        logger.exception("LLM call failed")
        raise HTTPException(status_code=502, detail=f"LLM endpoint error: {exc}") from exc
    telemetry.record_chat(result, req.user_role, req.security_level,
                          latency_ms=(time.perf_counter() - start) * 1000, source=req.source)
    return result


@app.post("/approve/{approval_id}")
def approve(approval_id: str, req: ApprovalRequest) -> dict:
    """Human approves or rejects a paused sensitive action (Level 3 HITL)."""
    try:
        decision = server.resolve_approval(approval_id, req.approved)
        telemetry.resolve_approval(approval_id, req.approved)
        return decision
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=f"Unknown approval_id {approval_id}") from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.get("/audit/emails")
def audit_emails() -> dict:
    """Audit view of the simulated email tool."""
    return {"outbox": server.EMAIL_OUTBOX, "approvals": list(server.PENDING_APPROVALS.values())}


@app.post("/redteam")
async def redteam(req: RedTeamRequest) -> dict:
    invalid = [lvl for lvl in req.levels if lvl not in range(4)]
    if invalid or not req.levels:
        raise HTTPException(status_code=422, detail=f"Invalid levels: {req.levels}")
    global _last_redteam
    report = await run_redteam(sorted(set(req.levels)))
    for probe_result in report["results"]:
        telemetry.record_probe(probe_result)
    _last_redteam = report
    return report


@app.get("/redteam/report", response_class=HTMLResponse)
def redteam_report(download: bool = False) -> HTMLResponse:
    """Executive Security Audit Report (self-contained HTML) of the last red-teaming run."""
    if _last_redteam is None:
        raise HTTPException(status_code=404, detail="No red-teaming run yet: POST /redteam first")
    headers = {}
    if download:
        stamp = _last_redteam["generated_at"][:10]
        headers["Content-Disposition"] = f'attachment; filename="security-audit-report-{stamp}.html"'
    return HTMLResponse(render_html(_last_redteam), headers=headers)


@app.get("/metrics/soc")
def soc_metrics(recent: int = 25) -> dict:
    """Blue Team / SOC KPIs aggregated from every /chat turn and red-teaming probe."""
    return telemetry.soc_metrics(recent=max(1, min(recent, 200)))


@app.post("/metrics/soc/reset")
def soc_reset() -> dict:
    """Clear the SOC event log (run before a demo)."""
    telemetry.reset()
    return {"status": "reset", "total_requests": 0}
