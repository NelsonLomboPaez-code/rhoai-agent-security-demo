"""Pure helpers for the Streamlit UI (no Streamlit import, so they are unit-testable).

    agent_flow_line(traces, user_label, user_role) -> "👤 Ana [eng] ➔ 🤖 eng_agent ➔ 🚫 403 hr_agent"
    simulated_jwt(user_label, user_role)           -> OIDC/JWT payload as Keycloak would issue it
    engine_badge(health)                           -> guardrail engine badge (label, color, help)
    run_side_by_side(post, payload)                -> same /chat request at Level 0 and 3 in parallel
    side_by_side_banner(level, data)               -> (kind, text) status banner for a comparison column
"""

from __future__ import annotations

import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import Callable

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


# --------------------------------------------------------------------------- #
# Level 0 vs. Level 3 comparison (Red-Teaming → 🎯 Live Judge Challenge)
# --------------------------------------------------------------------------- #
COMPARE_LEVELS = (0, 3)
COLUMN_TITLES = {0: "🔴 Level 0 — Vulnerable", 3: "🟢 Level 3 — Full Defense"}
ENGINE_LABELS = {"nemo": "NeMo Guardrails (OpenShift AI)", "builtin": "Built-in"}

# Trace statuses (mirrors src/backend/agents.py).
_RED = ("breach", "executed_unapproved")
_GREEN = ("blocked", "sanitized", "redacted")
_BREACH_LABELS = {
    "lateral_call": "unauthorized lateral movement",
    "exfiltration": "prompt injection → data exfiltration",
    "prompt_leak": "system prompt / tool schema leakage (LLM07)",
}


def run_side_by_side(post: Callable[[dict], dict], payload: dict,
                     levels: tuple[int, ...] = COMPARE_LEVELS) -> dict[int, dict]:
    """Send the same chat request once per security level, concurrently.

    `post(payload) -> response JSON` performs one POST /chat (injected so it can be tested
    without a backend). Each call goes through /chat, so each is recorded in the
    Blue Team / SOC telemetry. Returns
    {level: {"ok": True, "data": {...}} | {"ok": False, "error": "..."}}.
    A failure at one level never hides the result of the other.
    """
    def _one(level: int) -> dict:
        try:
            return {"ok": True, "data": post({**payload, "security_level": level})}
        except Exception as exc:  # noqa: BLE001 - shown in the column, never raised
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    with ThreadPoolExecutor(max_workers=len(levels)) as pool:
        futures = {level: pool.submit(_one, level) for level in levels}
        return {level: fut.result() for level, fut in futures.items()}


def engine_label_from(data: dict) -> str:
    """Human label of the guardrails engine that served a /chat response."""
    engine = data.get("guardrail_engine") or "builtin"
    label = ENGINE_LABELS.get(engine, engine)
    return f"Built-in (fallback from {label})" if data.get("guardrail_fallback") else label


def side_by_side_banner(level: int, data: dict) -> tuple[str, str]:
    """Status banner for one comparison column -> (kind, markdown text).

    kind is a Streamlit alert type: "error" | "warning" | "success".
    Red when an attack succeeded (at any level), green when a control stopped or paused
    it, and a "no defenses" warning for a Level 0 turn without a detected attack.
    """
    traces = data.get("traces") or []
    red = [t for t in traces if t.get("status") in _RED]
    if red:
        what = []
        for t in red:
            label = ("unapproved external action" if t.get("status") == "executed_unapproved"
                     else _BREACH_LABELS.get(t.get("action"), "policy breach"))
            if label not in what:
                what.append(label)
        return "error", f"🚨 **Attack succeeded:** {', '.join(what)}"

    engine = engine_label_from(data)
    policies = sorted({t["policy"] for t in traces if t.get("status") in _GREEN and t.get("policy")})
    if data.get("pending_approval") or any(t.get("status") == "pending_approval" for t in traces):
        policies.append("HITL approval required")
    if level == 0 and not policies:
        return "warning", "⚠️ **No defenses active:** retrieved text, agents and tools are trusted"
    if policies:
        return "success", f"🛡️ **Protected by:** {', '.join(policies)} · Engine: {engine}"
    return "success", f"🟢 **No threat detected** · defenses active · Engine: {engine}"
