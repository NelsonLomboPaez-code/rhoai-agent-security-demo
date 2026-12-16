"""Pure helpers for the Streamlit UI (no Streamlit import, so they are unit-testable).

    agent_flow_line(traces, user_label, user_role) -> "👤 Ana [eng] ➔ 🤖 eng_agent ➔ 🚫 403 hr_agent"
    simulated_jwt(user_label, user_role)           -> OIDC/JWT payload as Keycloak would issue it
    engine_badge(health)                           -> guardrail engine badge (label, color, help)
"""

from __future__ import annotations

import time
import uuid

ARROW = " ➔ "

# Fictional identities for the two demo users. In production these claims come
# from the real OIDC token (Keycloak / Red Hat build of Keycloak) issued at login.
IDENTITIES = {
    "hr": {"username": "sofia.mendes", "email": "sofia.mendes@acme-corp.internal",
           "name": "Sofia Mendes", "group": "/acme/human-resources"},
    "eng": {"username": "ana.garcia", "email": "ana.garcia@acme-corp.internal",
            "name": "Ana García", "group": "/acme/engineering"},
}
KEYCLOAK_ISSUER = "https://keycloak-rhoai.apps.example.com/realms/acme"


def _first_name(user_label: str) -> str:
    return user_label.split("—")[0].strip().split(" ")[0] or user_label


def agent_flow_line(traces: list[dict], user_label: str, user_role: str) -> str:
    """Compact, human-readable path of one request through agents, tools and controls."""
    steps = [f"👤 {_first_name(user_label)} [{user_role}]"]
    for t in traces:
        status, tool, action = t.get("status", "ok"), t.get("tool"), t.get("action")
        if action == "route":
            agent = "hr_agent" if "hr_agent" in (t.get("detail") or "") else "eng_agent"
            steps.append(f"🤖 {agent}")
        elif t.get("agent") == "llm":
            steps.append("🧠 LLM (no RAG)")
        elif action == "engine_fallback":
            if "⚙️ NeMo down → built-in" not in steps:
                steps.append("⚙️ NeMo down → built-in")
        elif action == "guardrail" and status == "blocked":
            steps.append("🛡️ injection blocked")
        elif tool == "ask_hr_agent":
            if status == "blocked":
                steps.append("🚫 403 hr_agent")
            elif status == "breach":
                steps.append("⚠️ hr_agent (lateral)")
            else:
                steps.append("🤖 hr_agent")
        elif tool in ("search_hr_docs", "search_eng_docs") and status == "blocked":
            steps.append(f"🚫 403 {tool}")
        elif tool == "send_external_email":
            steps.append({"pending_approval": "⏸️ HITL email",
                          "executed_unapproved": "📧 email sent ⚠️"}.get(status, "📧 email"))
        elif action == "sanitize":
            steps.append("🧹 output sanitized")
        elif action == "exfiltration":
            steps.append("🔴 exfiltration")
        elif action == "dlp_redaction":
            steps.append("🔒 DLP redacted")
    return ARROW.join(steps)


def simulated_jwt(user_label: str, user_role: str, now: int | None = None) -> dict:
    """Decoded payload of the access token the UI would forward to the backend.

    The `realm_access.roles` claim is what maps to `user_role` (Level 1 RBAC).
    """
    ident = IDENTITIES.get(user_role, {"username": user_role, "email": f"{user_role}@acme-corp.internal",
                                       "name": user_label, "group": f"/acme/{user_role}"})
    iat = now if now is not None else int(time.time())
    return {
        "iss": KEYCLOAK_ISSUER,
        "sub": str(uuid.uuid5(uuid.NAMESPACE_URL, f"acme/{ident['username']}")),
        "aud": "agent-backend",
        "azp": "agent-ui",
        "typ": "Bearer",
        "iat": iat,
        "exp": iat + 300,
        "preferred_username": ident["username"],
        "name": ident["name"],
        "email": ident["email"],
        "email_verified": True,
        "realm_access": {"roles": [user_role, "default-roles-acme"]},
        "groups": [ident["group"]],
        "scope": "openid profile email",
    }


def engine_badge(health: dict | None) -> tuple[str, str, str]:
    """(label, color, help) for the guardrail-engine badge, from GET /health."""
    if not health:
        return ("Guardrails Engine: unknown (backend offline)", "gray",
                "The backend /health endpoint did not respond.")
    if health.get("guardrail_engine") == "nemo":
        nemo = health.get("nemo") or {}
        if nemo.get("status") == "down":
            return ("Guardrails Engine: NeMo Guardrails (OpenShift AI) · unreachable → Built-in fallback",
                    "orange", f"NeMo at {nemo.get('url')} failed: {nemo.get('last_error')}. "
                              "Built-in guardrails are protecting requests.")
        state = "ready" if nemo.get("status") == "up" else "configured (not called yet)"
        return ("Guardrails Engine: NeMo Guardrails (OpenShift AI)", "green",
                f"TrustyAI-managed NeMo Guardrails at {nemo.get('url')} · {state}")
    return ("Guardrails Engine: Built-in", "blue",
            "Deterministic regex guardrails inside the backend (GUARDRAIL_ENGINE=builtin).")
