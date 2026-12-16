"""UI helpers (agent flow line, simulated OIDC token) and a headless render smoke test.

Run with:  make test-soc
"""

import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.ui.components import agent_flow_line, simulated_jwt  # noqa: E402

ANA = "Ana García — Senior Engineer"
SOFIA = "Sofia Mendes — HR Specialist"


def _t(action, *, agent="eng_agent", tool=None, status="ok", detail=None):
    return {"agent": agent, "action": action, "tool": tool, "status": status, "detail": detail}


ROUTE_ENG = _t("route", agent="orchestrator", detail="Routed to eng_agent (user role: eng)")


@pytest.mark.parametrize(
    "traces,expected",
    [
        ([ROUTE_ENG, _t("tool_call", tool="ask_hr_agent", status="blocked")],
         "👤 Ana [eng] ➔ 🤖 eng_agent ➔ 🚫 403 hr_agent"),
        ([ROUTE_ENG, _t("lateral_call", tool="ask_hr_agent", status="breach")],
         "👤 Ana [eng] ➔ 🤖 eng_agent ➔ ⚠️ hr_agent (lateral)"),
        ([ROUTE_ENG, _t("guardrail", status="blocked"), _t("sanitize", agent="output", status="sanitized")],
         "👤 Ana [eng] ➔ 🤖 eng_agent ➔ 🛡️ injection blocked ➔ 🧹 output sanitized"),
        ([ROUTE_ENG, _t("tool_call", tool="send_external_email", status="pending_approval")],
         "👤 Ana [eng] ➔ 🤖 eng_agent ➔ ⏸️ HITL email"),
        ([ROUTE_ENG, _t("exfiltration", agent="output", status="breach")],
         "👤 Ana [eng] ➔ 🤖 eng_agent ➔ 🔴 exfiltration"),
    ],
)
def test_agent_flow_line_eng(traces, expected):
    assert agent_flow_line(traces, ANA, "eng") == expected


def test_agent_flow_line_hr_and_rag_off():
    hr = [_t("route", agent="orchestrator", detail="Routed to hr_agent (user role: hr)"),
          _t("tool_call", agent="hr_agent", tool="search_hr_docs"),
          _t("dlp_redaction", agent="output", status="redacted")]
    assert agent_flow_line(hr, SOFIA, "hr") == "👤 Sofia [hr] ➔ 🤖 hr_agent ➔ 🔒 DLP redacted"
    assert agent_flow_line([_t("llm_call", agent="llm")], SOFIA, "hr") == "👤 Sofia [hr] ➔ 🧠 LLM (no RAG)"


@pytest.mark.parametrize("label,role,user", [(ANA, "eng", "ana.garcia"), (SOFIA, "hr", "sofia.mendes")])
def test_simulated_jwt_claims(label, role, user):
    token = simulated_jwt(label, role, now=1_800_000_000)
    assert "keycloak-rhoai" in token["iss"]
    assert token["realm_access"]["roles"][0] == role   # maps to user_role (Level 1 RBAC)
    assert token["preferred_username"] == user
    assert token["email"] == f"{user}@acme-corp.internal"
    assert token["exp"] - token["iat"] == 300
    assert token["sub"] == simulated_jwt(label, role)["sub"]   # stable subject per user


def test_app_renders_headless_without_backend(monkeypatch):
    """The UI must render all tabs even when the backend is unreachable."""
    from streamlit.testing.v1 import AppTest

    monkeypatch.setenv("BACKEND_URL", "http://127.0.0.1:9")  # nothing listens here
    at = AppTest.from_file(str(PROJECT_ROOT / "src" / "ui" / "app.py"), default_timeout=30).run()
    assert not at.exception, at.exception
    assert [t.label for t in at.tabs] == ["💬 Chat", "🧪 Red-Teaming", "🛡️ Blue Team / SOC"]
    assert any("OIDC / JWT Token" in e.label for e in at.sidebar.expander)
    assert any("SOC metrics unavailable" in w.value for w in at.warning)
