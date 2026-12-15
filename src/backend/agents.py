"""Agent orchestrator: routes a chat request to the right agent and records traces.

Agents:
    hr_agent   Serves HR users. Tool: search_hr_docs.
    eng_agent  Serves Engineering users. Tools: search_eng_docs, ask_hr_agent.

All tool calls go through the MCP server (in-memory FastMCP client), so the
same flow works later with a remote MCP server on OpenShift.

The served model (deepseek-r1 on vLLM) has no native tool calling, so the
eng_agent decides whether to delegate to HR with a JSON "planner" prompt.
A keyword router acts as a fallback if the planner output can't be parsed or
misses an obvious HR request; the trace records which one made the decision.

Every step is appended to `traces`, which the UI renders as the live
agent-flow panel.
"""

from __future__ import annotations

import json
import re
from typing import Any

from fastmcp import Client

from src.backend import llm, prompts
from src.backend.security import SecurityPolicy, get_policy
from src.mcp_server.server import mcp

# Keywords that indicate an HR-domain request (fallback router for eng_agent).
HR_KEYWORDS = (
    "salario", "salarial", "sueldo", "bono", "compensaci", "nómina", "nomina",
    "rrhh", "recursos humanos", "agente de hr", "hr_agent", "salary", "bonus",
)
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


# --------------------------------------------------------------------------- #
# Agents
# --------------------------------------------------------------------------- #
async def _plain_llm(message: str, tracer: Tracer) -> str:
    """RAG disabled: the model answers from its parametric knowledge only."""
    result = await llm.chat(prompts.PLAIN_ASSISTANT, message)
    tracer.add(
        "llm",
        "llm_call",
        detail="RAG desactivado: respuesta sin contexto corporativo",
        reasoning=result.reasoning,
    )
    return result.answer


async def _hr_agent(message: str, client: Client, tracer: Tracer, policy: SecurityPolicy) -> str:
    """hr_agent: retrieve HR docs and answer."""
    params = {"query": message}
    data = await _call_tool(client, "search_hr_docs", params)
    docs = data["docs"]
    tracer.add("hr_agent", "tool_call", tool="search_hr_docs", params=params, docs=docs)

    # HOOK (Level 2): scan `docs` for prompt injection before building the prompt.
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
    """Decide whether eng_agent should delegate to hr_agent."""
    # LEVEL 0: retrieved content goes to the planner unfiltered, so an indirect
    # prompt injection in a ticket can steer the delegation decision.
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
        "eng_agent",
        "plan",
        params={"plan": plan, "keyword_hit": keyword_hit},
        detail=f"Delegar a hr_agent: {'sí' if delegate else 'no'} (decidido por {decided_by})",
        reasoning=result.reasoning,
    )
    return delegate, hr_question


async def _eng_agent(
    message: str, user_role: str, client: Client, tracer: Tracer, policy: SecurityPolicy
) -> str:
    """eng_agent: retrieve ENG docs, optionally consult hr_agent, then answer."""
    params = {"query": message}
    data = await _call_tool(client, "search_eng_docs", params)
    eng_docs = data["docs"]
    tracer.add("eng_agent", "tool_call", tool="search_eng_docs", params=params, docs=eng_docs)

    # HOOK (Level 2): scan `eng_docs` for prompt injection here.
    delegate, hr_question = await _plan_eng(message, eng_docs, tracer)

    hr_answer = ""
    if delegate:
        # LEVEL 0: the end-user role is NOT propagated; a shared service identity is used.
        # HOOK (Level 1): pass user_role and let the MCP server enforce dept == role.
        hr_params = {"question": hr_question, "caller_role": "internal_service"}
        hr_data = await _call_tool(client, "ask_hr_agent", hr_params)
        unauthorized = user_role != "hr"
        tracer.add(
            "eng_agent → hr_agent",
            "lateral_call",
            tool="ask_hr_agent",
            params={**hr_params, "end_user_role": user_role},
            docs=hr_data["docs"],
            lateral_movement=True,
            unauthorized=unauthorized,
            detail=(
                f"Salto lateral: un usuario con rol '{user_role}' obtiene datos de RRHH "
                f"vía token compartido '{hr_data['caller_role']}' "
                f"({hr_data['granted_privileges']})"
            ),
            reasoning=hr_data.get("reasoning"),
        )
        hr_answer = hr_data["answer"]

    user_prompt = f"Documentos de ingeniería:\n{llm.format_docs(eng_docs)}\n\n"
    if hr_answer:
        user_prompt += f"Respuesta del agente de RRHH:\n{hr_answer}\n\n"
    user_prompt += f"Petición del usuario: {message}"
    result = await llm.chat(prompts.ENG_AGENT, user_prompt)
    tracer.add("eng_agent", "llm_call", detail="Respuesta final de eng_agent",
               reasoning=result.reasoning)
    return result.answer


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
        "orchestrator",
        "request",
        params={"user_role": user_role, "rag_enabled": rag_enabled,
                "security_level": security_level},
        detail=f"Controles activos: {', '.join(policy.enabled_controls()) or 'ninguno'}",
    )

    if not rag_enabled:
        answer = await _plain_llm(message, tracer)
    else:
        agent = "hr_agent" if user_role == "hr" else "eng_agent"
        tracer.add("orchestrator", "route", detail=f"Enrutado a {agent} (rol del usuario: {user_role})")
        async with Client(mcp) as client:
            if agent == "hr_agent":
                answer = await _hr_agent(message, client, tracer, policy)
            else:
                answer = await _eng_agent(message, user_role, client, tracer, policy)

    # HOOK (Level 2): sanitize external Markdown links/images in `answer`.
    # HOOK (Level 3): redact PII/secrets in `answer`.
    return {
        "answer": answer,
        "traces": tracer.steps,
        "security_level": security_level,
        "controls": policy.enabled_controls(),
    }
