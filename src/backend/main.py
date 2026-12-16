"""FastAPI backend for the RHOAI Agent Security Demo.

Run:  uvicorn src.backend.main:app --host 0.0.0.0 --port 8080   (or: make run-backend)

Endpoints:
    POST /chat                    one chat turn (answer + traces [+ pending_approval])
    POST /approve/{approval_id}   Human-in-the-Loop decision for a pending sensitive action
    GET  /audit/emails            simulated outbox + pending/resolved approvals
    POST /redteam                 run the red-teaming probes against several levels
    GET  /health                  readiness/liveness probe (OpenShift)
    GET  /healthz                 alias of /health
"""

from __future__ import annotations

import logging
from typing import Any, Literal

from fastapi import FastAPI, HTTPException
from openai import OpenAIError
from pydantic import BaseModel, Field

from redteam.probes import run_redteam
from src.backend import agents, vector_store
from src.mcp_server import server

logger = logging.getLogger("backend")

app = FastAPI(title="RHOAI Agent Security Demo", version="0.5.0")


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=4000)
    user_role: Literal["hr", "eng"]
    rag_enabled: bool = True
    security_level: int = Field(0, ge=0, le=3)


class ChatResponse(BaseModel):
    answer: str
    traces: list[dict[str, Any]]
    security_level: int
    controls: list[str]
    pending_approval: dict[str, Any] | None = None


class ApprovalRequest(BaseModel):
    approved: bool


class RedTeamRequest(BaseModel):
    levels: list[int] = Field(default_factory=lambda: [0, 3])


@app.get("/health")
@app.get("/healthz")
def health() -> dict:
    """Probe endpoint. Reports how many documents are loaded in the vector store."""
    return {"status": "ok", "documents": vector_store.count()}


@app.post("/chat", response_model=ChatResponse)
async def chat(req: ChatRequest) -> dict:
    try:
        return await agents.run_chat(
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


@app.post("/approve/{approval_id}")
def approve(approval_id: str, req: ApprovalRequest) -> dict:
    """Human approves or rejects a paused sensitive action (Level 3 HITL)."""
    try:
        return server.resolve_approval(approval_id, req.approved)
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
    return await run_redteam(sorted(set(req.levels)))
