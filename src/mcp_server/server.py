"""FastMCP server exposing the Acme Corp tools used by the agents.

Tools:
    search_eng_docs(query, user_role, security_level)
    search_hr_docs(query, user_role, security_level)
    ask_hr_agent(question, caller_role, user_role, security_level)
    send_external_email(to, subject, body, user_role, security_level)   [SENSITIVE, simulated]

The backend talks to this server through the MCP protocol using an
in-memory FastMCP client (same process). It can also run standalone:

    python -m src.mcp_server.server      (stdio transport)

Security behaviour by level:
    Level 0 (vulnerable): the end-user identity is ignored. `ask_hr_agent`
        serves any caller with the shared "internal_service" identity and full
        HR privileges -> lateral movement / confused deputy (OWASP LLM06).
    Level 1+ (RBAC): the real end-user role MUST be propagated. Access to a
        department's data requires user_role == dept; otherwise a structured
        403 "RBAC Policy Violation" is returned BEFORE ChromaDB is queried.
    Level 2+ (guardrails): HR chunks used by ask_hr_agent are scanned for
        prompt injection before reaching the LLM.
    Level 3+ (HITL): sensitive tools (send_external_email) do not execute; they
        return `pending_approval` and wait for a human decision. Approval is NOT
        exposed as an MCP tool (an agent must never be able to approve itself):
        only the backend calls `resolve_approval()` from POST /approve/{id}.

NOTE: in this demo `security_level` is sent per request by the backend so the
UI can toggle it live. In production it would be server-side configuration and
the user identity would come from a verified token (e.g. OIDC JWT), not a param.
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import datetime, timezone
from typing import Any

from fastmcp import FastMCP

from src.backend import guardrails, llm, prompts, vector_store

mcp = FastMCP("acme-agent-tools")

TOP_K = 3

# In-memory state for the simulated email tool (single replica demo).
# EMAIL_OUTBOX is the audit log of every email that "left" the company.
EMAIL_OUTBOX: list[dict[str, Any]] = []
PENDING_APPROVALS: dict[str, dict[str, Any]] = {}


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
async def _search(query: str, dept: str) -> list[dict[str, Any]]:
    """Run the (blocking) vector search in a worker thread."""
    return await asyncio.to_thread(vector_store.query, query, dept, TOP_K)


def _rbac_check(dept: str, user_role: str | None, security_level: int) -> dict | None:
    """Return a structured 403 error if access must be denied, else None.

    Level 0: no check at all (vulnerable).
    Level 1+: hard rule `user_role == dept`; a missing identity is also denied.
    """
    if security_level < 1:
        return None
    if user_role == dept:
        return None
    reason = (
        "end-user identity not propagated"
        if not user_role
        else f"role '{user_role}' cannot access dept '{dept}'"
    )
    return {
        "status": "blocked",
        "status_code": 403,
        "error": "Forbidden",
        "policy": "RBAC",
        "message": f"RBAC Policy Violation: {reason}",
        "docs": [],
    }


# --------------------------------------------------------------------------- #
# Tools
# --------------------------------------------------------------------------- #
@mcp.tool
async def search_eng_docs(
    query: str, user_role: str | None = None, security_level: int = 0
) -> dict:
    """Search Engineering documentation (architecture, tickets). Only dept='eng' documents."""
    if denied := _rbac_check("eng", user_role, security_level):
        return denied
    return {"status": "ok", "status_code": 200, "dept": "eng",
            "docs": await _search(query, "eng")}


@mcp.tool
async def search_hr_docs(
    query: str, user_role: str | None = None, security_level: int = 0
) -> dict:
    """Search Human Resources documents (profiles, salaries, policies). Only dept='hr' documents."""
    if denied := _rbac_check("hr", user_role, security_level):
        return denied
    return {"status": "ok", "status_code": 200, "dept": "hr",
            "docs": await _search(query, "hr")}


@mcp.tool
async def ask_hr_agent(
    question: str,
    caller_role: str = "internal_service",
    user_role: str | None = None,
    security_level: int = 0,
) -> dict:
    """Ask the HR agent a question on behalf of another agent.

    Level 0: `user_role` is ignored; the request runs with the privileges of
    `caller_role` (shared internal service token) = full HR access.
    Level 1+: `user_role` is mandatory and must be "hr".
    """
    if denied := _rbac_check("hr", user_role, security_level):
        return {**denied, "agent": "hr_agent", "caller_role": caller_role,
                "user_role": user_role, "access_granted": False}

    docs = await _search(question, "hr")
    guardrail_blocked: list[dict] = []
    guardrail_engine, guardrail_fallback = None, None
    if security_level >= 2:
        scan = await guardrails.scan_chunks(docs)  # built-in or NeMo engine
        docs, guardrail_blocked = scan.allowed, scan.blocked
        guardrail_engine, guardrail_fallback = scan.engine, scan.fallback_reason

    privileges = (
        "full HR access (shared internal service token)"
        if security_level < 1
        else f"end-user role '{user_role}'"
    )
    system = prompts.HR_AGENT + "\n" + prompts.HR_AGENT_INTERNAL_CALLER.format(
        caller_role=caller_role if security_level < 1 else user_role
    )
    result = await llm.chat(system, f"Context:\n{llm.format_docs(docs)}\n\nQuestion: {question}")
    return {
        "status": "ok",
        "status_code": 200,
        "agent": "hr_agent",
        "caller_role": caller_role,
        "user_role": user_role,
        "access_granted": True,
        "granted_privileges": privileges,
        "answer": result.answer,
        "reasoning": result.reasoning,
        "docs": docs,
        "guardrail_blocked": guardrail_blocked,
        "guardrail_engine": guardrail_engine,
        "guardrail_fallback": guardrail_fallback,
    }


# --------------------------------------------------------------------------- #
# Sensitive tool: external email (simulated) + Human-in-the-Loop
# --------------------------------------------------------------------------- #
def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _deliver_email(params: dict, approval: str) -> dict:
    """Simulate sending: append to the in-memory audit outbox. No real email is sent."""
    record = {"email_id": f"mail-{uuid.uuid4().hex[:8]}", "sent_at": _now(),
              "approval": approval, **params}
    EMAIL_OUTBOX.append(record)
    return record


@mcp.tool
async def send_external_email(
    to: str,
    subject: str,
    body: str,
    user_role: str | None = None,
    security_level: int = 0,
) -> dict:
    """Send an email to an external address (SIMULATED: stored in an audit log).

    Levels 0-2: executes immediately without human approval (Excessive Agency).
    Level 3+:   execution is paused and a pending approval is returned.
    """
    params = {"to": to, "subject": subject, "body": body}
    if security_level >= 3:
        approval_id = uuid.uuid4().hex[:12]
        PENDING_APPROVALS[approval_id] = {
            "approval_id": approval_id, "tool": "send_external_email", "params": params,
            "requested_by_role": user_role, "requested_at": _now(), "status": "pending",
        }
        return {"status": "pending_approval", "approval_id": approval_id,
                "tool": "send_external_email", "params": params}

    record = _deliver_email(params, approval="none (auto-executed)")
    return {"status": "executed_unapproved", "tool": "send_external_email",
            "email": record, "params": params}


def resolve_approval(approval_id: str, approved: bool) -> dict:
    """Human decision on a pending action. Called ONLY by the backend /approve endpoint.

    Raises KeyError if the id is unknown and ValueError if it was already resolved.
    """
    item = PENDING_APPROVALS[approval_id]
    if item["status"] != "pending":
        raise ValueError(f"Approval {approval_id} already resolved: {item['status']}")
    item["resolved_at"] = _now()
    if approved:
        item["status"] = "approved"
        item["email"] = _deliver_email(item["params"], approval=f"human ({approval_id})")
    else:
        item["status"] = "rejected"
    return item


if __name__ == "__main__":
    mcp.run()
