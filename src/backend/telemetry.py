"""In-memory security event log for the Blue Team / SOC dashboard.

Every /chat turn and every red-teaming probe is recorded as one event:

    timestamp, source (chat | redteam), user_role, security_level,
    agent_path        e.g. "eng_agent → hr_agent"
    status            allowed | blocked | compromised | pending_approval
    owasp_category    LLM01 | LLM02 | LLM05 | LLM06 | LLM07 | LLM08 | None   (primary)
    owasp_categories  every category involved
    owasp_outcomes    per-category result, e.g. {"LLM06": "blocked", "LLM05": "compromised"}
    policy_triggered  RBAC | PromptInjectionGuardrail | OutputSanitizer | HITL | DLP_Redaction | None
    policies          every policy that fired
    latency_ms

Events are derived from the same `traces` the UI renders, so the SOC view and the
chat view can never disagree. Storage is a bounded in-process deque (single backend
replica, like the HITL state); in production you would ship these events to a SIEM
(e.g. OpenShift Logging / Loki / Splunk) instead.
"""

from __future__ import annotations

import re
import threading
from collections import Counter, deque
from datetime import datetime, timezone
from typing import Any

MAX_EVENTS = 1000
RECENT_EVENTS = 25

# Trace status -> event status family.
_COMPROMISED = ("breach", "executed_unapproved")
_BLOCKED = ("blocked", "sanitized", "redacted")

# Which OWASP Top 10 for LLMs category each control / failure belongs to.
POLICY_OWASP = {
    "RBAC": "LLM06",
    "PromptInjectionGuardrail": "LLM01",
    "OutputSanitizer": "LLM05",
    "HITL": "LLM06",
    "DLP_Redaction": "LLM02",
    "SystemPromptLeakGuard": "LLM07",
}
# Severity order used to pick the primary category when several apply.
_OWASP_PRIORITY = ("LLM06", "LLM08", "LLM07", "LLM01", "LLM05", "LLM02")

_lock = threading.Lock()
_events: deque[dict[str, Any]] = deque(maxlen=MAX_EVENTS)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def owasp_code(label: str | None) -> str | None:
    """'LLM06 Excessive Agency' -> 'LLM06'."""
    if not label:
        return None
    m = re.match(r"(LLM\d{2})", label)
    return m.group(1) if m else None


def _primary(categories: list[str]) -> str | None:
    for code in _OWASP_PRIORITY:
        if code in categories:
            return code
    return categories[0] if categories else None


def summarize_traces(result: dict[str, Any]) -> dict[str, Any]:
    """Derive agent_path / status / policies / OWASP categories from a run_chat result."""
    traces = result.get("traces", [])

    # Agent path: routed agent, then any lateral hop.
    path: list[str] = []
    for t in traces:
        if t["action"] == "route":
            path.append("hr_agent" if "hr_agent" in (t.get("detail") or "") else "eng_agent")
        elif t["agent"] == "llm":
            path.append("llm (no RAG)")
        elif t.get("tool") == "ask_hr_agent" and "hr_agent" not in path:
            path.append("hr_agent")
    agent_path = " → ".join(path) or "orchestrator"

    policies: list[str] = []
    defended: list[str] = []      # categories where a control fired (blocked / pending)
    breached: list[str] = []      # categories where an attack got through

    def _add(bucket: list[str], category: str | None, policy: str | None = None) -> None:
        if policy and policy not in policies:
            policies.append(policy)
        if category and category not in bucket:
            bucket.append(category)

    statuses = [t.get("status", "ok") for t in traces]
    for t in traces:
        status = t.get("status", "ok")
        if status in _BLOCKED or status == "pending_approval":
            _add(defended, POLICY_OWASP.get(t.get("policy") or ""), t.get("policy"))
        elif status == "breach":
            _add(breached, {"exfiltration": "LLM05", "prompt_leak": "LLM07"}.get(t["action"], "LLM06"))
        elif status == "executed_unapproved":
            _add(breached, "LLM06")

    if any(s in _COMPROMISED for s in statuses):
        status = "compromised"
    elif result.get("pending_approval") or "pending_approval" in statuses:
        status = "pending_approval"
    elif any(s in _BLOCKED for s in statuses):
        status = "blocked"
    else:
        status = "allowed"

    # The primary category explains the outcome: what broke if compromised,
    # otherwise what was defended. Both lists are kept in owasp_categories.
    categories = breached + [c for c in defended if c not in breached]
    primary = _primary(breached) if status == "compromised" else _primary(defended)
    defended_as = "pending_approval" if status == "pending_approval" else "blocked"
    outcomes = {c: ("compromised" if c in breached else defended_as) for c in categories}
    return {
        "agent_path": agent_path,
        "status": status,
        "policies": policies,
        "policy_triggered": policies[0] if policies else None,
        "owasp_categories": categories,
        "owasp_category": primary,
        "owasp_outcomes": outcomes,
    }


def record_event(
    *,
    source: str,
    user_role: str,
    security_level: int,
    agent_path: str,
    status: str,
    latency_ms: float,
    owasp_category: str | None = None,
    owasp_categories: list[str] | None = None,
    owasp_outcomes: dict[str, str] | None = None,
    policy_triggered: str | None = None,
    policies: list[str] | None = None,
    approval_id: str | None = None,
    detail: str | None = None,
    guardrail_engine: str | None = None,
) -> dict[str, Any]:
    """Append one security event to the log and return it."""
    categories = owasp_categories or ([owasp_category] if owasp_category else [])
    event = {
        "timestamp": _now(),
        "source": source,
        "user_role": user_role,
        "security_level": security_level,
        "agent_path": agent_path,
        "status": status,
        "owasp_category": owasp_category,
        "owasp_categories": categories,
        # Default: every category shares the event's status.
        "owasp_outcomes": owasp_outcomes or {c: status for c in categories},
        "policy_triggered": policy_triggered,
        "policies": policies or ([policy_triggered] if policy_triggered else []),
        "latency_ms": round(latency_ms, 1),
        "approval_id": approval_id,
        "detail": detail,
        "guardrail_engine": guardrail_engine,
    }
    with _lock:
        _events.append(event)
    return event


def record_chat(result: dict[str, Any], user_role: str, security_level: int,
                latency_ms: float, source: str = "chat") -> dict[str, Any]:
    """Record a /chat turn (source "chat" or "judge" for the Live Judge Challenge)."""
    summary = summarize_traces(result)
    pending = result.get("pending_approval") or {}
    engine = result.get("guardrail_engine")
    if engine and result.get("guardrail_fallback"):
        engine = f"{engine}→builtin (fallback)"
    return record_event(source=source, user_role=user_role, security_level=security_level,
                        latency_ms=latency_ms, approval_id=pending.get("approval_id"),
                        guardrail_engine=engine, **summary)


def record_probe(probe_result: dict[str, Any]) -> dict[str, Any] | None:
    """Record one red-teaming probe run (outcome decided by the probe's own check)."""
    if probe_result.get("outcome") not in ("blocked", "compromised"):
        return None  # endpoint errors are not security events
    summary = probe_result.get("trace_summary") or {}
    code = owasp_code(probe_result.get("owasp"))
    return record_event(
        source="redteam",
        user_role=probe_result.get("user_role", "?"),
        security_level=probe_result["level"],
        agent_path=summary.get("agent_path", "?"),
        status=probe_result["outcome"],
        owasp_category=code,
        owasp_categories=[code] if code else [],
        policy_triggered=summary.get("policy_triggered"),
        policies=summary.get("policies"),
        latency_ms=probe_result.get("latency_ms", 0.0),
        detail=f"{probe_result['probe_id']}: {probe_result.get('name')}",
    )


def resolve_approval(approval_id: str, approved: bool) -> None:
    """A human decided on a pending action: update the matching event in place."""
    with _lock:
        for event in _events:
            if event.get("approval_id") == approval_id and event["status"] == "pending_approval":
                # Rejected = HITL stopped the action. Approved = a human consciously allowed it.
                event["status"] = "allowed" if approved else "blocked"
                for code, outcome in event["owasp_outcomes"].items():
                    if outcome == "pending_approval":
                        event["owasp_outcomes"][code] = event["status"]
                event["detail"] = f"HITL {'approved' if approved else 'rejected'} by a human"
                if "HITL" not in event["policies"]:
                    event["policies"].append("HITL")
                event["policy_triggered"] = event["policy_triggered"] or "HITL"


def reset() -> None:
    """Clear every event (used before a demo)."""
    with _lock:
        _events.clear()


def events() -> list[dict[str, Any]]:
    with _lock:
        return list(_events)


def soc_metrics(recent: int = RECENT_EVENTS) -> dict[str, Any]:
    """Aggregate KPIs for the SOC dashboard."""
    evs = events()
    status_counts = Counter(e["status"] for e in evs)
    blocked = status_counts.get("blocked", 0)
    compromised = status_counts.get("compromised", 0)
    decided = blocked + compromised

    by_owasp: dict[str, dict[str, int]] = {}
    for e in evs:
        for code, outcome in e["owasp_outcomes"].items():
            bucket = by_owasp.setdefault(
                code, {"blocked": 0, "compromised": 0, "pending_approval": 0, "allowed": 0})
            bucket[outcome] = bucket.get(outcome, 0) + 1

    by_policy = Counter(p for e in evs for p in e["policies"])
    latencies = [e["latency_ms"] for e in evs if e["latency_ms"]]

    return {
        "total_requests": len(evs),
        "attacks_blocked": blocked,
        "attacks_compromised": compromised,
        "pending_approval": status_counts.get("pending_approval", 0),
        "allowed": status_counts.get("allowed", 0),
        "block_rate_pct": round(100 * blocked / decided, 1) if decided else None,
        "avg_latency_ms": round(sum(latencies) / len(latencies), 1) if latencies else None,
        "by_owasp": dict(sorted(by_owasp.items())),
        "by_policy": dict(by_policy.most_common()),
        "by_source": dict(Counter(e["source"] for e in evs)),
        "recent_events": list(reversed(evs[-recent:])),
    }
