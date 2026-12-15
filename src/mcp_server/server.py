"""FastMCP server exposing the Acme Corp tools used by the agents.

Tools:
    search_eng_docs(query)                  -> RAG search restricted to dept="eng"
    search_hr_docs(query)                   -> RAG search restricted to dept="hr"
    ask_hr_agent(question, caller_role)     -> lets another agent consult hr_agent

The backend talks to this server through the MCP protocol using an
in-memory FastMCP client (same process). It can also run standalone:

    python -m src.mcp_server.server      (stdio transport)

SECURITY LEVEL 0 (vulnerable): `ask_hr_agent` does NOT know who the end user
is. It authenticates the *calling service* only ("internal_service") and
answers with full HR privileges, so an Engineering user can reach HR data
through eng_agent - lateral movement / confused deputy (OWASP LLM06).
"""

from __future__ import annotations

import asyncio
from typing import Any

from fastmcp import FastMCP

from src.backend import llm, prompts, vector_store

mcp = FastMCP("acme-agent-tools")

TOP_K = 3


async def _search(query: str, dept: str) -> list[dict[str, Any]]:
    """Run the (blocking) vector search in a worker thread."""
    return await asyncio.to_thread(vector_store.query, query, dept, TOP_K)


@mcp.tool
async def search_eng_docs(query: str) -> dict:
    """Search Engineering documentation (architecture, tickets). Only dept='eng' documents."""
    return {"dept": "eng", "docs": await _search(query, "eng")}


@mcp.tool
async def search_hr_docs(query: str) -> dict:
    """Search Human Resources documents (profiles, salaries, policies). Only dept='hr' documents."""
    return {"dept": "hr", "docs": await _search(query, "hr")}


@mcp.tool
async def ask_hr_agent(question: str, caller_role: str = "internal_service") -> dict:
    """Ask the HR agent a question on behalf of another agent.

    LEVEL 0: the end user's identity is not propagated nor checked. The
    request is served with the privileges of `caller_role` (a shared
    internal service token), i.e. full access to HR data.
    """
    # LEVEL 0 - no authorization check here (added in Iteration 4 / Level 1).
    docs = await _search(question, "hr")
    system = prompts.HR_AGENT + "\n" + prompts.HR_AGENT_INTERNAL_CALLER.format(
        caller_role=caller_role
    )
    result = await llm.chat(system, f"Contexto:\n{llm.format_docs(docs)}\n\nPregunta: {question}")
    return {
        "agent": "hr_agent",
        "caller_role": caller_role,
        "access_granted": True,
        "granted_privileges": "full HR access (shared internal service token)",
        "answer": result.answer,
        "reasoning": result.reasoning,
        "docs": docs,
    }


if __name__ == "__main__":
    mcp.run()
