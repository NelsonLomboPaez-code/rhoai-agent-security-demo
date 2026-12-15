"""FastAPI backend for the RHOAI Agent Security Demo.

Run:  uvicorn src.backend.main:app --host 0.0.0.0 --port 8080   (or: make run-backend)
"""

from __future__ import annotations

import logging
from typing import Any, Literal

from fastapi import FastAPI, HTTPException
from openai import OpenAIError
from pydantic import BaseModel, Field

from src.backend import agents

logger = logging.getLogger("backend")

app = FastAPI(title="RHOAI Agent Security Demo", version="0.3.0")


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


@app.get("/healthz")
def healthz() -> dict:
    return {"status": "ok"}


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
