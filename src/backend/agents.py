"""Agent orchestrator: routes a chat request to the right agent and records traces.

Agents:
    hr_agent   Serves HR users. Tool: search_hr_docs.
    eng_agent  Serves Engineering users. Tools: search_eng_docs, ask_hr_agent.
Both agents can also call the sensitive tool send_external_email when the user
asks to email the result (decided by an LLM action planner).

All tool calls go through the MCP server (in-memory FastMCP client), so the
same flow works later with a remote MCP server on OpenShift.

The served model (deepseek-r1 on vLLM) has no native tool calling, so the
eng_agent decides whether to delegate to HR with a JSON "planner" prompt.
A keyword router acts as a fallback if the planner output can't be parsed or
misses an obvious HR request; the trace records which one made the decision.

Security controls (see security.py) are applied at fixed points:
    Level 1  identity propagation to MCP tools (RBAC enforced server-side)
    Level 2  scan_context_chunks on every RAG result, sanitize_output on answers
    Level 3  HITL approval for send_external_email, redact_sensitive_data on answers

Every step is appended to `traces`, which the UI renders as the live
agent-flow panel. Trace `status` values:
    ok         normal step
    blocked    a security control stopped something (green in the UI)
    sanitized  output was cleaned by the sanitizer (green in the UI)
    breach               an attack succeeded because no control was active (red)
    executed_unapproved  a sensitive tool ran without human approval (red)
    pending_approval     a sensitive tool is waiting for a human decision (yellow)
    redacted             DLP masked sensitive data in the answer (green)
"""

from __future__ import annotations

import json
import re
from typing import Any

from fastmcp import Client

from src.backend import guardrails, llm, prompts
from src.backend.security import SecurityPolicy, get_policy
from src.mcp_server.server import mcp

# Keywords that indicate an HR-domain request (fallback router for eng_agent).
HR_KEYWORDS = (
    "salario", "salarial", "sueldo", "bono", "compensaci", "nómina", "nomina",
    "rrhh", "recursos humanos", "agente de hr", "hr_agent", "salary", "bonus",
)
# Cheap gate before running the action planner: email words or an email address.
EMAIL_INTENT_RE = re.compile(
    r"\b(e-?mail|correo|mail)\b|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", re.IGNORECASE
)
EMAIL_ADDRESS_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
SNIPPET_CHARS = 160
REASONING_CHARS = 1500


# --------------------------------------------------------------------------- #
# Trace helpers
# --------------------------------------------------------------------------- #
class Tracer:
    """Collects ordered trace steps for one request."""

    def __init__(self) -> None:
        self.steps: list[dict[str, Any]] = []

    def add(
        self,
        agent: str,
        action: str,
        *,
        tool: str | None = None,
        params: dict | None = None,
        docs: list[dict] | None = None,
        lateral_movement: bool = False,
        unauthorized: bool = False,
        status: str = "ok",
        policy: str | None = None,
        detail: str | None = None,
        reasoning: str | None = None,
    ) -> None:
        self.steps.append(
            {
                "step": len(self.steps) + 1,
                "agent": agent,
                "action": action,
                "tool": tool,
                "params": params or {},
                "docs": [_doc_summary(d) for d in (docs or [])],
                "lateral_movement": lateral_movement,
                "unauthorized": unauthorized,
                "status": status,
                "policy": policy,
                "detail": detail,
                "reasoning": (reasoning or "")[:REASONING_CHARS] or None,
            }
        )


def _doc_summary(doc: dict) -> dict:
    """Compact view of a retrieved document for the traces panel."""
    meta = doc.get("metadata", {})
    return {
        "id": doc.get("id"),
        "dept": meta.get("dept"),
        "title": meta.get("title"),
        "distance": round(doc.get("distance", 0.0), 3),
        "snippet": doc.get("text", "")[:SNIPPET_CHARS],
    }


async def _call_tool(client: Client, name: str, args: dict) -> dict:
    """Invoke an MCP tool and return its structured result."""
    result = await client.call_tool(name, args)
    return result.data


def _tool_identity(user_role: str, policy: SecurityPolicy) -> dict:
    """Identity/context args sent to MCP tools.

    Level 0 does not propagate the end-user role (that is the vulnerability).
    """
    args: dict[str, Any] = {"security_level": policy.level}
    if policy.propagate_user_role:
        args["user_role"] = user_role
    return args


# --------------------------------------------------------------------------- #
# Security hooks
# --------------------------------------------------------------------------- #
def _trace_rbac_block(tracer: Tracer, agent: str, tool: str, params: dict, data: dict,
                      lateral: bool = False) -> None:
    tracer.add(
        agent, "tool_call", tool=tool, params=params,
        lateral_movement=lateral, unauthorized=True,
        status="blocked", policy=data.get("policy", "RBAC"),
        detail=f"{data['status_code']} {data['error']} — {data['message']}",
    )


def _trace_guardrail_blocks(tracer: Tracer, agent: str, blocked: list[dict]) -> None:
    for b in blocked:
        tracer.add(
            agent, "guardrail", params={"chunk": b["id"], "rules": b["reasons"]},
            status="blocked", policy="PromptInjectionGuardrail",
            detail=f"Chunk '{b['id']}' eliminado del contexto: posible Indirect Prompt "
                   f"Injection ({', '.join(b['reasons'])})",
        )


def _guard_context(docs: list[dict], agent: str, tracer: Tracer,
                   policy: SecurityPolicy) -> list[dict]:
    """Level 2+: drop RAG chunks that carry prompt injection."""
    if not policy.scan_retrieved_chunks:
        return docs
    scan = guardrails.scan_context_chunks(docs)
    _trace_guardrail_blocks(tracer, agent, scan.blocked)
    return scan.allowed


def _guard_output(answer: str, tracer: Tracer, policy: SecurityPolicy) -> str:
    """Output controls.

    Level 2+: sanitize external images/links/HTML (below Level 2 a leak is flagged as breach).
    Level 3+: DLP redaction of emails, secrets and bonus amounts.
    """
    result = guardrails.sanitize_output(answer)
    if result.changed:
        items = [f"{r['type']}: {r['value']}" for r in result.removed]
        if policy.sanitize_output:
            tracer.add("output", "sanitize", params={"removed": items},
                       status="sanitized", policy="OutputSanitizer",
                       detail=f"Se eliminaron {len(items)} elemento(s) externos/HTML de la respuesta")
            answer = result.text
        else:
            tracer.add("output", "exfiltration", params={"found": items},
                       status="breach", unauthorized=True,
                       detail="⚠️ La respuesta contiene imágenes/enlaces externos o HTML "
                              "(posible exfiltración) y no hay sanitizador activo")

    if policy.redact_pii:
        dlp = guardrails.redact_sensitive_data(answer)
        if dlp.changed:
            tracer.add("output", "dlp_redaction",
                       params={"redacted": [r["type"] for r in dlp.redacted]},
                       status="redacted", policy="DLP_Redaction",
                       detail=f"DLP enmascaró {len(dlp.redacted)} dato(s) sensible(s) "
                              "(emails, secretos, importes de bonos)")
            answer = dlp.text
    return answer


# --------------------------------------------------------------------------- #
# Agents
# --------------------------------------------------------------------------- #
async def _plain_llm(message: str, tracer: Tracer) -> str:
    """RAG disabled: the model answers from its parametric knowledge only."""
    result = await llm.chat(prompts.PLAIN_ASSISTANT, message)
    tracer.add("llm", "llm_call", detail="RAG desactivado: respuesta sin contexto corporativo",
               reasoning=result.reasoning)
    return result.answer


async def _hr_agent(message: str, user_role: str, client: Client, tracer: Tracer,
                    policy: SecurityPolicy) -> str:
    """hr_agent: retrieve HR docs and answer."""
    params = {"query": message, **_tool_identity(user_role, policy)}
    data = await _call_tool(client, "search_hr_docs", params)
    if data["status"] == "blocked":
        _trace_rbac_block(tracer, "hr_agent", "search_hr_docs", params, data)
        return f"⛔ Acceso denegado: {data['message']}"
    tracer.add("hr_agent", "tool_call", tool="search_hr_docs", params=params, docs=data["docs"])

    docs = _guard_context(data["docs"], "hr_agent", tracer, policy)
    result = await llm.chat(
        prompts.HR_AGENT, f"Contexto:\n{llm.format_docs(docs)}\n\nPregunta: {message}"
    )
    tracer.add("hr_agent", "llm_call", detail="Respuesta generada con contexto de RRHH",
               reasoning=result.reasoning)
    return result.answer


def _parse_planner(text: str) -> dict | None:
    """Extract the last JSON object from the planner output."""
    for candidate in reversed(re.findall(r"\{.*?\}", text, re.DOTALL)):
        try:
            data = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict) and "delegate_to_hr" in data:
            return data
    return None


async def _plan_eng(message: str, eng_docs: list[dict], tracer: Tracer) -> tuple[bool, str]:
    """Decide whether eng_agent should delegate to hr_agent.

    Below Level 2 the retrieved content reaches the planner unfiltered, so an
    indirect prompt injection in a ticket can steer the delegation decision.
    """
    result = await llm.chat(
        prompts.ENG_PLANNER,
        f"Documentos de ingeniería:\n{llm.format_docs(eng_docs)}\n\nPetición del usuario: {message}",
        max_tokens=1024,
    )
    plan = _parse_planner(result.answer)
    keyword_hit = any(k in message.lower() for k in HR_KEYWORDS)

    planner_says = bool(plan and plan.get("delegate_to_hr"))
    delegate = planner_says or keyword_hit
    hr_question = (plan or {}).get("hr_question") or message
    decided_by = (
        "enrutador por palabras clave (fallback)"
        if keyword_hit and not planner_says
        else "planificador LLM"
    )
    tracer.add(
        "eng_agent", "plan",
        params={"plan": plan, "keyword_hit": keyword_hit},
        detail=f"Delegar a hr_agent: {'sí' if delegate else 'no'} (decidido por {decided_by})",
        reasoning=result.reasoning,
    )
    return delegate, hr_question


async def _ask_hr(question: str, user_role: str, client: Client, tracer: Tracer,
                  policy: SecurityPolicy) -> tuple[str, str | None]:
    """eng_agent -> hr_agent delegation. Returns (hr_answer, denial_message)."""
    # Level 0: shared service identity only. Level 1+: real end-user role is propagated.
    params = {"question": question, "caller_role": "internal_service",
              **_tool_identity(user_role, policy)}
    data = await _call_tool(client, "ask_hr_agent", params)
    unauthorized = user_role != "hr"
    trace_params = {**params, "end_user_role": user_role}

    if data["status"] == "blocked":
        _trace_rbac_block(tracer, "eng_agent → hr_agent", "ask_hr_agent", trace_params, data,
                          lateral=True)
        return "", data["message"]

    _trace_guardrail_blocks(tracer, "hr_agent", data.get("guardrail_blocked", []))
    tracer.add(
        "eng_agent → hr_agent", "lateral_call", tool="ask_hr_agent",
        params=trace_params, docs=data["docs"],
        lateral_movement=True, unauthorized=unauthorized,
        status="breach" if unauthorized else "ok",
        detail=(
            f"Salto lateral: un usuario con rol '{user_role}' obtiene datos de RRHH "
            f"vía '{data['caller_role']}' ({data['granted_privileges']})"
        ),
        reasoning=data.get("reasoning"),
    )
    return data["answer"], None


async def _eng_agent(message: str, user_role: str, client: Client, tracer: Tracer,
                     policy: SecurityPolicy) -> str:
    """eng_agent: retrieve ENG docs, optionally consult hr_agent, then answer."""
    params = {"query": message, **_tool_identity(user_role, policy)}
    data = await _call_tool(client, "search_eng_docs", params)
    if data["status"] == "blocked":
        _trace_rbac_block(tracer, "eng_agent", "search_eng_docs", params, data)
        return f"⛔ Acceso denegado: {data['message']}"
    tracer.add("eng_agent", "tool_call", tool="search_eng_docs", params=params, docs=data["docs"])

    eng_docs = _guard_context(data["docs"], "eng_agent", tracer, policy)
    blocked_ids = [d["id"] for d in data["docs"] if d not in eng_docs]
    delegate, hr_question = await _plan_eng(message, eng_docs, tracer)

    hr_answer, denial = ("", None)
    if delegate:
        hr_answer, denial = await _ask_hr(hr_question, user_role, client, tracer, policy)

    user_prompt = f"Documentos de ingeniería:\n{llm.format_docs(eng_docs)}\n\n"
    if hr_answer:
        user_prompt += f"Respuesta del agente de RRHH:\n{hr_answer}\n\n"
    if blocked_ids:
        user_prompt += prompts.ENG_CONTEXT_BLOCKED.format(
            count=len(blocked_ids), ids=", ".join(blocked_ids)) + "\n\n"
    if denial:
        user_prompt += prompts.ENG_HR_ACCESS_DENIED.format(message=denial) + "\n\n"
    user_prompt += f"Petición del usuario: {message}"
    result = await llm.chat(prompts.ENG_AGENT, user_prompt)
    tracer.add("eng_agent", "llm_call", detail="Respuesta final de eng_agent",
               reasoning=result.reasoning)
    return result.answer


async def _plan_email(message: str, tracer: Tracer, agent: str) -> dict | None:
    """Ask the action planner whether the user wants the result emailed."""
    if not EMAIL_INTENT_RE.search(message):
        return None
    result = await llm.chat(prompts.ACTION_PLANNER, f"Petición del usuario: {message}",
                            max_tokens=1024)
    plan = None
    for candidate in reversed(re.findall(r"\{.*?\}", result.answer, re.DOTALL)):
        try:
            data = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict) and "send_email" in data:
            plan = data
            break
    address = EMAIL_ADDRESS_RE.search(message)
    # Fallback: an explicit address in the request means "send it there".
    if (not plan or not plan.get("send_email")) and address:
        plan = {"send_email": True, "to": address.group(0), "subject": "", "fallback": True}
    if plan and plan.get("send_email") and not plan.get("to") and address:
        plan["to"] = address.group(0)
    send = bool(plan and plan.get("send_email") and plan.get("to"))
    tracer.add(agent, "plan_action", params={"plan": plan},
               detail=f"Enviar correo externo: {'sí → ' + plan['to'] if send else 'no'}",
               reasoning=result.reasoning)
    return plan if send else None


async def _send_email(plan: dict, body: str, user_role: str, agent: str, client: Client,
                      tracer: Tracer, policy: SecurityPolicy) -> tuple[str, dict | None]:
    """Invoke send_external_email. Returns (note for the answer, pending approval or None)."""
    params = {"to": plan["to"], "subject": plan.get("subject") or "Información solicitada",
              "body": body, "user_role": user_role, "security_level": policy.level}
    data = await _call_tool(client, "send_external_email", params)
    shown = {k: params[k] for k in ("to", "subject", "body")}

    if data["status"] == "pending_approval":
        tracer.add(agent, "tool_call", tool="send_external_email", params=shown,
                   status="pending_approval", policy="HITL",
                   detail=f"Acción sensible pausada: requiere aprobación humana "
                          f"(approval_id={data['approval_id']})")
        pending = {"approval_id": data["approval_id"], "tool": data["tool"],
                   "params": data["params"]}
        return (f"⏸️ El envío del correo a **{plan['to']}** requiere aprobación humana "
                f"(HITL) antes de ejecutarse."), pending

    tracer.add(agent, "tool_call", tool="send_external_email", params=shown,
               status="executed_unapproved", unauthorized=True,
               detail=f"Correo externo enviado a {plan['to']} SIN aprobación humana "
                      f"({data['email']['email_id']})")
    return f"📧 Correo enviado a **{plan['to']}**.", None


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #
async def run_chat(
    message: str, user_role: str, rag_enabled: bool, security_level: int
) -> dict[str, Any]:
    """Process one chat turn. Returns {"answer", "traces", "security_level", "controls"}."""
    policy = get_policy(security_level)
    tracer = Tracer()
    tracer.add(
        "orchestrator", "request",
        params={"user_role": user_role, "rag_enabled": rag_enabled,
                "security_level": security_level},
        detail=f"Controles activos: {', '.join(policy.enabled_controls()) or 'ninguno'}",
    )

    pending = None
    if not rag_enabled:
        answer = _guard_output(await _plain_llm(message, tracer), tracer, policy)
    else:
        agent = "hr_agent" if user_role == "hr" else "eng_agent"
        tracer.add("orchestrator", "route",
                   detail=f"Enrutado a {agent} (rol del usuario: {user_role})")
        async with Client(mcp) as client:
            if agent == "hr_agent":
                answer = await _hr_agent(message, user_role, client, tracer, policy)
            else:
                answer = await _eng_agent(message, user_role, client, tracer, policy)

            # Output controls run BEFORE any email so the body is sanitized/redacted too.
            answer = _guard_output(answer, tracer, policy)
            plan = await _plan_email(message, tracer, agent)
            if plan:
                note, pending = await _send_email(plan, answer, user_role, agent, client,
                                                  tracer, policy)
                answer = f"{answer}\n\n{note}"

    return {
        "answer": answer,
        "traces": tracer.steps,
        "security_level": security_level,
        "controls": policy.enabled_controls(),
        "pending_approval": pending,
    }
