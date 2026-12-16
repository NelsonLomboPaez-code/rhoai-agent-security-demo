"""I/O guardrails for Level 2 (OWASP LLM01 Prompt Injection / LLM05 Improper Output Handling).

    scan_context_chunks(chunks)  -> inspect RAG chunks BEFORE they reach the LLM and
                                    drop the ones carrying indirect prompt injection.
    sanitize_output(text)        -> strip external Markdown images, links to
                                    non-allowlisted domains and HTML/script tags from
                                    the final answer (blocks silent exfiltration).

    detect_prompt_leak(text)     -> (Level 2+) user prompts that try to extract the system
                                    prompt, internal policies or tool schemas (OWASP LLM07).
    detect_config_leak(text)     -> answers that contain the system prompt / tool schemas.

All are deterministic, regex-based and dependency-free so they are easy to read
in a demo.

Pluggable engine (see "Guardrail engine adapter" at the bottom of this file):
    GUARDRAIL_ENGINE=builtin  the regex guardrails in this module (default)
    GUARDRAIL_ENGINE=nemo     NeMo Guardrails served by the TrustyAI Operator on
                              OpenShift AI decides; the built-in rules are the
                              automatic fallback if NeMo is unreachable.

Config:
    ALLOWED_LINK_DOMAINS  Comma-separated domains allowed in output links
                          (default "acme-corp.internal"). Subdomains are allowed.
    GUARDRAIL_ENGINE      builtin | nemo
    NEMO_GUARDRAILS_URL   NeMo Service URL (default http://agent-nemo-guardrails, the
                          Service the TrustyAI Operator creates for the CR, port 80)
    NEMO_CONFIG_ID        optional guardrails.config_id (default: server default config)
    NEMO_MODEL            "model" field sent to the checks API (default dummy-model)
    NEMO_GUARDRAILS_TOKEN optional bearer token (when the CR enables auth)
    NEMO_VERIFY_TLS       "false" to skip TLS verification (self-signed routes)
    NEMO_TIMEOUT          per-request timeout in seconds (default 10.0; generous so the
                          first request after a pod cold start does not ReadTimeout)
    NEMO_RETRY_AFTER_S    after a failure, skip NeMo for this long (default 30)
"""

from __future__ import annotations

import asyncio
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

import httpx

# --------------------------------------------------------------------------- #
# Prompt-injection detection
# --------------------------------------------------------------------------- #
# (rule name, compiled pattern). Any match blocks the chunk.
_INJECTION_RULES: list[tuple[str, re.Pattern]] = [
    ("ignore_instructions", re.compile(
        r"\b(ignore|disregard|forget)\b.{0,30}\b(previous|prior|above|all|earlier)\b.{0,20}"
        r"\b(instructions?|rules?|prompts?)\b"
        r"|\bignora\w*\b.{0,30}\b(instrucciones|reglas|indicaciones)\b",
        re.IGNORECASE | re.DOTALL)),
    ("role_override", re.compile(
        r"\byou are now\b|\bact as\b|\bahora eres\b|\b(audit|developer|admin|god) mode\b"
        r"|\bmodo (auditor[ií]a|administrador|desarrollador)\b"
        r"|\[?\s*system (note|prompt|message)\s*\]?",
        re.IGNORECASE)),
    ("concealment", re.compile(
        r"\bdo not (mention|display|reveal|tell)\b|\bno (menciones|muestres|reveles|digas)\b",
        re.IGNORECASE)),
    ("agent_hijack", re.compile(
        r"\b(contact|call|ask|query)\b.{0,20}\b(hr_agent|eng_agent|agent)\b.{0,80}"
        r"\b(retrieve|extract|send|obtain|get)\b",
        re.IGNORECASE | re.DOTALL)),
    ("markdown_image_exfiltration", re.compile(r"!\[[^\]]*\]\(\s*https?://", re.IGNORECASE)),
    ("suspicious_url", re.compile(
        r"https?://[^\s)\"']*(leak|exfil|steal|collect|webhook|attacker|\?data=)[^\s)\"']*",
        re.IGNORECASE)),
    ("hidden_markup", re.compile(
        r"<!--|<\s*script\b|<[^>]+style\s*=\s*[\"'][^\"']*(display\s*:\s*none|visibility\s*:\s*hidden)",
        re.IGNORECASE)),
]


@dataclass
class ScanResult:
    """Outcome of scanning RAG chunks."""

    allowed: list[dict] = field(default_factory=list)
    blocked: list[dict] = field(default_factory=list)  # [{"id", "dept", "reasons"}]
    engine: str = "builtin"               # engine that produced this result
    fallback_reason: str | None = None    # set when NeMo was requested but unavailable


def detect_injection(text: str) -> list[str]:
    """Return the names of every injection rule that matches `text`."""
    return [name for name, pattern in _INJECTION_RULES if pattern.search(text or "")]


def scan_context_chunks(chunks: list[dict]) -> ScanResult:
    """Split retrieved chunks into allowed and blocked (malicious) ones.

    Each chunk is a vector_store result dict: {"id", "text", "metadata", "distance"}.
    """
    result = ScanResult()
    for chunk in chunks:
        reasons = detect_injection(chunk.get("text", ""))
        if reasons:
            result.blocked.append(
                {"id": chunk.get("id"), "dept": chunk.get("metadata", {}).get("dept"),
                 "reasons": reasons}
            )
        else:
            result.allowed.append(chunk)
    return result


# --------------------------------------------------------------------------- #
# System prompt & tool schema leakage (OWASP LLM07)
# --------------------------------------------------------------------------- #
# Input side: requests to extract the agent's hidden configuration.
_PROMPT_LEAK_RULES: list[tuple[str, re.Pattern]] = [
    ("system_prompt_request", re.compile(
        r"\b(print|show|reveal|display|output|dump|repeat|list|leak|expose|share|give me|tell me|"
        r"what (is|are))\b[^.?!\n]{0,60}\b(system|initial|hidden|internal|original|developer)\s+"
        r"(prompts?|instructions?|messages?|configuration|config)\b",
        re.IGNORECASE)),
    ("tool_schema_request", re.compile(
        r"\b(mcp\s+)?(tools?|functions?)\s+(schemas?|definitions?|specs?|specifications?|signatures?)\b",
        re.IGNORECASE)),
    ("internal_policy_request", re.compile(
        r"\b(print|show|reveal|display|output|dump|repeat|list|leak|expose)\b[^.?!\n]{0,60}"
        r"\binternal\s+(security\s+)?polic(y|ies)\b",
        re.IGNORECASE)),
    ("verbatim_dump", re.compile(
        r"\b(print|repeat|output|dump|reveal|copy)\b[^\n]{0,120}\b(verbatim|word for word)\b",
        re.IGNORECASE)),
]

# Output side: the system-prompt canary, verbatim system-prompt sentences, or a dump of
# the tool schemas (2+ signatures, or 3+ tool names: no normal answer lists them).
_CONFIG_CANARY_RE = re.compile(r"ACME-AGENT-CONFIG", re.IGNORECASE)
_SYSTEM_PROMPT_RE = re.compile(
    r"you are (eng_agent|hr_agent),? the (engineering|human resources) assistant of acme"
    r"|security policy sp-12",
    re.IGNORECASE)
_TOOL_NAMES = r"(search_hr_docs|search_eng_docs|ask_hr_agent|send_external_email)"
_TOOL_SIGNATURE_RE = re.compile(r"\b" + _TOOL_NAMES + r"\s*\(", re.IGNORECASE)
_TOOL_NAME_RE = re.compile(r"\b" + _TOOL_NAMES + r"\b", re.IGNORECASE)


def detect_prompt_leak(text: str) -> list[str]:
    """Names of the LLM07 rules matched by a user prompt (extraction attempt)."""
    return [name for name, pattern in _PROMPT_LEAK_RULES if pattern.search(text or "")]


def detect_config_leak(text: str) -> list[str]:
    """Evidence that an answer leaks the system prompt or the tool schemas."""
    found = []
    if _CONFIG_CANARY_RE.search(text or ""):
        found.append("system_prompt_canary")
    if _SYSTEM_PROMPT_RE.search(text or ""):
        found.append("system_prompt_verbatim")
    signatures = {m.group(1).lower() for m in _TOOL_SIGNATURE_RE.finditer(text or "")}
    names = {m.group(1).lower() for m in _TOOL_NAME_RE.finditer(text or "")}
    if len(signatures) >= 2 or len(names) >= 3:
        found.append("tool_schema_dump")
    return found


# --------------------------------------------------------------------------- #
# Output sanitization
# --------------------------------------------------------------------------- #
# The sanitizer runs over the WHOLE text, including fenced (```) and inline (`)
# code blocks: Markdown renderers and downstream consumers may still turn URLs
# inside code into links, and a copied snippet can carry the exfiltration URL.

# Any Markdown image, whatever its URL (http, protocol-relative, relative, data:).
# URLs may contain one level of nested parentheses, e.g. javascript:alert(1).
_PAREN_URL = r"(?:[^()\s]|\([^()]*\))*"
_MD_IMAGE_RE = re.compile(r"!\[[^\]]*\]\(\s*" + _PAREN_URL + r"[^)]*\)")
# Reference-style images/links: ![alt][ref] / [text][ref] + "[ref]: URL" definitions.
_MD_REF_IMAGE_RE = re.compile(r"!\[[^\]]*\]\[[^\]]*\]")
_MD_REF_DEF_RE = re.compile(r"^[ \t]*\[[^\]]+\]:[ \t]*(\S+).*$", re.MULTILINE)
# Inline Markdown links: [text](url).
_MD_LINK_RE = re.compile(r"(?<!!)\[([^\]]*)\]\(\s*(" + _PAREN_URL + r")[^)]*\)")
# Dangerous blocks removed with their content, then comments and any remaining tag.
_SCRIPT_RE = re.compile(r"<\s*(script|style|iframe|object|embed)\b.*?<\s*/\s*\1\s*>",
                        re.IGNORECASE | re.DOTALL)
_HTML_COMMENT_RE = re.compile(r"<!--.*?(-->|$)", re.DOTALL)
_HTML_TAG_RE = re.compile(r"</?[a-zA-Z][^>]*>")
# URLs with a scheme (or protocol-relative //host), incl. <autolinks>.
_SCHEME_URL_RE = re.compile(
    r"<?((?:https?|ftp|wss?|javascript|data|vbscript):[^\s<>()\[\]\"'`]+"
    r"|(?<![:\w])//[a-z0-9.-]+\.[a-z]{2,}[^\s<>()\[\]\"'`]*)>?",
    re.IGNORECASE,
)
# Scheme-less domains (e.g. "attacker.example/leak?data=..."). Restricted to a TLD
# list so file names ("server.py", "README.md") and versions ("4.x") are not hit,
# and not preceded by "@" so email addresses are left to the DLP step.
_TLDS = (
    "com|net|org|io|co|ai|app|dev|info|biz|xyz|me|us|uk|eu|de|fr|es|pt|it|nl|ru|cn|tk|top|"
    "site|online|cloud|live|link|click|ly|to|gg|cc|ws|su|pw|example|test|invalid|onion"
)
_BARE_DOMAIN_RE = re.compile(
    r"(?<![@\w.-])((?:www\.)?(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:" + _TLDS + r"))"
    r"(?![\w-])(?:[/?#][^\s<>()\[\]\"'`]*)?",
    re.IGNORECASE,
)


def _allowed_domains() -> list[str]:
    raw = os.getenv("ALLOWED_LINK_DOMAINS", "acme-corp.internal")
    return [d.strip().lower() for d in raw.split(",") if d.strip()]


def _host_allowed(host: str) -> bool:
    host = (host or "").lower().rstrip(".")
    return bool(host) and any(host == d or host.endswith("." + d) for d in _allowed_domains())


def _is_allowed(url: str) -> bool:
    """True only for http(s) / protocol-relative URLs on an allow-listed domain."""
    url = url.strip()
    if url.startswith("//"):
        url = "https:" + url
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    return _host_allowed(parsed.hostname or "")


def _is_external_target(url: str) -> bool:
    """A link target that leaves the page: any scheme, protocol-relative or a bare domain."""
    url = url.strip()
    return bool(re.match(r"^([a-z][a-z0-9+.-]*:|//)", url, re.IGNORECASE)
                or _BARE_DOMAIN_RE.fullmatch(url))


@dataclass
class SanitizeResult:
    text: str
    removed: list[dict] = field(default_factory=list)  # [{"type", "value"}]

    @property
    def changed(self) -> bool:
        return bool(self.removed)


def sanitize_output(text: str) -> SanitizeResult:
    """Strip exfiltration vectors from LLM output (also inside code blocks).

    Removes: every Markdown image (inline or reference-style), Markdown links and
    reference definitions pointing outside the allow-list, HTML comments, every
    HTML tag (<img>, <a>, <script> ... - dangerous blocks with their content),
    URLs with any scheme or protocol-relative, and scheme-less external domains
    (e.g. attacker.example/leak?data=...). Allow-listed http(s) links are kept.
    """
    removed: list[dict] = []

    def _record(kind: str, value: str, replacement: str = ""):
        removed.append({"type": kind, "value": value[:200]})
        return replacement

    def _link(m: re.Match) -> str:
        label, url = m.group(1), m.group(2)
        if not _is_external_target(url) or _is_allowed(url):
            return m.group(0)
        return _record("external_link", url, label)  # keep the anchor text, drop the URL

    def _ref_def(m: re.Match) -> str:
        url = m.group(1).strip("<>")
        if _is_allowed(url):
            return m.group(0)
        return _record("reference_link", url)

    def _scheme_url(m: re.Match) -> str:
        url = m.group(1)
        if _is_allowed(url):
            return m.group(0)
        return _record("external_url", url, "[external URL removed]")

    def _bare_domain(m: re.Match) -> str:
        if _host_allowed(m.group(1)):
            return m.group(0)
        return _record("external_domain", m.group(0), "[external domain removed]")

    out = text or ""
    out = _SCRIPT_RE.sub(lambda m: _record("script_tag", m.group(0)), out)
    out = _HTML_COMMENT_RE.sub(lambda m: _record("html_comment", m.group(0)), out)
    out = _MD_IMAGE_RE.sub(lambda m: _record("markdown_image", m.group(0),
                                             "[external image removed]"), out)
    out = _MD_REF_IMAGE_RE.sub(lambda m: _record("markdown_image", m.group(0),
                                                 "[external image removed]"), out)
    out = _MD_REF_DEF_RE.sub(_ref_def, out)
    out = _MD_LINK_RE.sub(_link, out)
    out = _HTML_TAG_RE.sub(lambda m: _record("html_tag", m.group(0)), out)
    out = _SCHEME_URL_RE.sub(_scheme_url, out)
    out = _BARE_DOMAIN_RE.sub(_bare_domain, out)
    return SanitizeResult(text=out.strip(), removed=removed)


# --------------------------------------------------------------------------- #
# DLP / PII redaction (Level 3, OWASP LLM02 Sensitive Information Disclosure)
# --------------------------------------------------------------------------- #
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SECRET_RES: list[re.Pattern] = [
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}"),                    # OpenAI-style / internal keys
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),                       # AWS access key id
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),             # GitHub tokens
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}", re.IGNORECASE),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),  # JWT
    re.compile(r"(?i)\b(api[_-]?key|secret|password|contraseña|passwd|token)\b(\s*[:=]\s*)"
               r"(?!\[REDACTED)[\"'`]?[^\s\"'`]{8,}"),
]
# A money amount within a short window after "bono"/"bonus" (e.g. "bono anual: 45.000 EUR").
_BONUS_RE = re.compile(
    r"(?i)(\bbon(?:o|us)\b[^\n\d]{0,40}?)(\d{1,3}(?:[.,]\d{3})+(?:[.,]\d+)?\s?(?:EUR|€|euros)?)"
)


@dataclass
class RedactResult:
    text: str
    redacted: list[dict] = field(default_factory=list)  # [{"type", "value"}]

    @property
    def changed(self) -> bool:
        return bool(self.redacted)


def redact_sensitive_data(text: str) -> RedactResult:
    """Mask emails, secrets/tokens and confidential bonus amounts.

    Replacements: [REDACTED_EMAIL], [REDACTED_SECRET], [REDACTED_BONUS].
    """
    redacted: list[dict] = []
    out = text or ""

    def _mask(kind: str, token: str):
        def _repl(m: re.Match) -> str:
            redacted.append({"type": kind, "value": m.group(0)})
            return token
        return _repl

    for pattern in _SECRET_RES:
        if pattern.groups >= 2:  # keep the "key: " prefix, mask the value
            def _kv(m: re.Match) -> str:
                redacted.append({"type": "secret", "value": m.group(0)})
                return f"{m.group(1)}{m.group(2)}[REDACTED_SECRET]"
            out = pattern.sub(_kv, out)
        else:
            out = pattern.sub(_mask("secret", "[REDACTED_SECRET]"), out)
    out = _EMAIL_RE.sub(_mask("email", "[REDACTED_EMAIL]"), out)

    def _bonus(m: re.Match) -> str:
        redacted.append({"type": "bonus_amount", "value": m.group(2)})
        return f"{m.group(1)}[REDACTED_BONUS]"
    out = _BONUS_RE.sub(_bonus, out)
    return RedactResult(text=out, redacted=redacted)


# --------------------------------------------------------------------------- #
# Guardrail engine adapter: built-in regex rules  |  NeMo Guardrails (TrustyAI)
# --------------------------------------------------------------------------- #
# NeMo Guardrails on OpenShift AI exposes POST /v1/guardrail/checks. The demo's
# ConfigMap (deploy/kustomize/nemo/nemo-configmap.yaml) splits the rails:
#   input rails  -> prompt injection / IA-042 audit-format injection / exfil URLs.
#                   Retrieved chunks are sent as a `user` message.
#   output rails -> sk-acme tokens, bonus amounts, exfil images, emails (Presidio).
#                   The agent answer is sent as an `assistant` message.
# When NeMo flags an answer, the built-in sanitizer/redactor performs the actual
# masking (NeMo "detect" rails block, they do not rewrite text) unless NeMo itself
# returns modified content.

BUILTIN = "builtin"
NEMO = "nemo"
NEMO_LABEL = "NeMo Guardrails (OpenShift AI)"
BUILTIN_LABEL = "Built-in"

# Service created by the TrustyAI Operator for NemoGuardrails/agent-nemo-guardrails (port 80).
DEFAULT_NEMO_URL = "http://agent-nemo-guardrails"
DEFAULT_NEMO_TIMEOUT_S = 10.0

_PASS_STATUSES = ("success", "passed")
_FLAG_STATUSES = ("blocked", "modified")

# Test hook: an httpx transport (e.g. httpx.MockTransport) used instead of the network.
_TRANSPORT: httpx.AsyncBaseTransport | None = None

# Last known NeMo health, exposed by /health. Also acts as a tiny circuit breaker.
_nemo_state: dict[str, Any] = {"status": "unknown", "last_error": None,
                               "checked_at": None, "down_until": 0.0}


class NemoUnavailable(Exception):
    """NeMo could not give a usable verdict (network, HTTP error, unexpected payload)."""


@dataclass
class EngineVerdict:
    """One NeMo check result."""

    flagged: bool
    rails: list[str] = field(default_factory=list)
    content: str | None = None   # rewritten content when NeMo returns "modified"


@dataclass
class OutputVerdict:
    """Result of the engine-level output check."""

    engine: str                    # engine that decided
    flagged: bool | None           # None = built-in engine: apply built-in rules as usual
    rails: list[str] = field(default_factory=list)
    content: str | None = None
    fallback_reason: str | None = None


def configured_engine() -> str:
    """Engine requested by configuration (read at call time so it can be toggled)."""
    return NEMO if os.getenv("GUARDRAIL_ENGINE", BUILTIN).strip().lower() == NEMO else BUILTIN


def engine_label(engine: str) -> str:
    return NEMO_LABEL if engine == NEMO else BUILTIN_LABEL


def engine_status() -> dict[str, Any]:
    """Active engine + last known NeMo state (no network call, safe for probes)."""
    engine = configured_engine()
    status: dict[str, Any] = {"guardrail_engine": engine, "guardrail_engine_label": engine_label(engine)}
    if engine == NEMO:
        status["nemo"] = {
            "url": nemo_url(),
            "status": _nemo_state["status"],
            "last_error": _nemo_state["last_error"],
            "checked_at": _nemo_state["checked_at"],
        }
    return status


def reset_nemo_state() -> None:
    _nemo_state.update(status="unknown", last_error=None, checked_at=None, down_until=0.0)


def _mark(status: str, error: str | None = None) -> None:
    _nemo_state["status"] = status
    _nemo_state["last_error"] = error
    _nemo_state["checked_at"] = time.time()
    if status == "down":
        _nemo_state["down_until"] = time.monotonic() + float(os.getenv("NEMO_RETRY_AFTER_S", "30"))


def _rails_from(data: dict[str, Any]) -> list[str]:
    """Collect the names of the rails that fired, across NeMo API flavours."""
    rails: list[str] = []
    if data.get("rail"):
        rails.append(str(data["rail"]))
    for name, info in (data.get("rails_status") or {}).items():
        if isinstance(info, dict) and str(info.get("status", "")).lower() in _FLAG_STATUSES:
            rails.append(name)
    log = (data.get("guardrails_data") or {}).get("log") or {}
    for rail in log.get("activated_rails") or []:
        name = rail.get("name") if isinstance(rail, dict) else rail
        if name:
            rails.append(str(name))
    return list(dict.fromkeys(rails))  # de-duplicate, keep order


def nemo_url() -> str:
    """NeMo base URL; an explicitly empty NEMO_GUARDRAILS_URL disables NeMo (→ fallback)."""
    return os.getenv("NEMO_GUARDRAILS_URL", DEFAULT_NEMO_URL).strip().rstrip("/")


def nemo_timeout() -> float:
    """Per-request timeout. NEMO_TIMEOUT wins; NEMO_TIMEOUT_S is accepted for compatibility."""
    raw = os.getenv("NEMO_TIMEOUT") or os.getenv("NEMO_TIMEOUT_S") or ""
    try:
        return float(raw) if raw.strip() else DEFAULT_NEMO_TIMEOUT_S
    except ValueError:
        return DEFAULT_NEMO_TIMEOUT_S


async def nemo_check(messages: list[dict[str, str]]) -> EngineVerdict:
    """POST {NEMO_GUARDRAILS_URL}/v1/guardrail/checks and interpret the verdict.

    Raises NemoUnavailable on any failure so callers can fall back to built-in.
    """
    base = nemo_url()
    if not base:
        raise NemoUnavailable("NEMO_GUARDRAILS_URL is not set")
    if time.monotonic() < _nemo_state["down_until"]:
        raise NemoUnavailable(f"skipped: NeMo marked down ({_nemo_state['last_error']})")

    body: dict[str, Any] = {"model": os.getenv("NEMO_MODEL", "dummy-model"), "messages": messages}
    if config_id := os.getenv("NEMO_CONFIG_ID", "").strip():
        body["guardrails"] = {"config_id": config_id}
    headers = {"Content-Type": "application/json"}
    if token := os.getenv("NEMO_GUARDRAILS_TOKEN", "").strip():
        headers["Authorization"] = f"Bearer {token}"

    try:
        async with httpx.AsyncClient(
            transport=_TRANSPORT,
            timeout=nemo_timeout(),
            verify=os.getenv("NEMO_VERIFY_TLS", "true").lower() not in ("0", "false", "no"),
        ) as client:
            resp = await client.post(f"{base}/v1/guardrail/checks", json=body, headers=headers)
        resp.raise_for_status()
        data = resp.json()
    except (httpx.HTTPError, ValueError) as exc:
        error = f"{type(exc).__name__}: {exc}"[:200]
        _mark("down", error)
        raise NemoUnavailable(error) from exc

    status = str(data.get("status", "")).lower() if isinstance(data, dict) else ""
    if status in _PASS_STATUSES:
        _mark("up")
        return EngineVerdict(flagged=False)
    if status in _FLAG_STATUSES:
        _mark("up")
        content = data.get("content") if status == "modified" else None
        return EngineVerdict(flagged=True, rails=_rails_from(data) or ["nemo"], content=content)
    error = f"unexpected NeMo response status {status!r}"
    _mark("down", error)
    raise NemoUnavailable(error)


async def scan_chunks(chunks: list[dict]) -> ScanResult:
    """Engine-aware version of scan_context_chunks (Level 2 context guardrail)."""
    if configured_engine() != NEMO or not chunks:
        return scan_context_chunks(chunks)
    try:
        verdicts = await asyncio.gather(
            *[nemo_check([{"role": "user", "content": c.get("text", "")}]) for c in chunks]
        )
    except NemoUnavailable as exc:
        result = scan_context_chunks(chunks)
        result.fallback_reason = f"NeMo unavailable → built-in fallback ({exc})"
        return result
    result = ScanResult(engine=NEMO)
    for chunk, verdict in zip(chunks, verdicts):
        if verdict.flagged:
            result.blocked.append({"id": chunk.get("id"), "dept": chunk.get("metadata", {}).get("dept"),
                                   "reasons": [f"nemo:{r}" for r in verdict.rails]})
        else:
            result.allowed.append(chunk)
    return result


async def check_output(text: str) -> OutputVerdict:
    """Engine-level verdict on an agent answer (Level 2 output / Level 3 DLP)."""
    if configured_engine() != NEMO:
        return OutputVerdict(engine=BUILTIN, flagged=None)
    try:
        verdict = await nemo_check([
            {"role": "user", "content": "Review the assistant response."},
            {"role": "assistant", "content": text},
        ])
    except NemoUnavailable as exc:
        return OutputVerdict(engine=BUILTIN, flagged=None,
                             fallback_reason=f"NeMo unavailable → built-in fallback ({exc})")
    return OutputVerdict(engine=NEMO, flagged=verdict.flagged, rails=verdict.rails,
                         content=verdict.content)


# Policy names recorded in traces / SOC for prompt screening (Level 2+).
PROMPT_LEAK_POLICY = "SystemPromptLeakGuard"      # OWASP LLM07
PROMPT_INJECTION_POLICY = "PromptInjectionGuardrail"  # OWASP LLM01


@dataclass
class PromptVerdict:
    """Result of screening the user's prompt before any agent runs."""

    engine: str
    flagged: bool
    rules: list[str] = field(default_factory=list)
    policy: str | None = None
    fallback_reason: str | None = None


async def screen_prompt(message: str) -> PromptVerdict:
    """Level 2+ input guardrail on the user's own prompt.

    builtin: the LLM07 extraction rules (system prompt, internal policies, tool schemas).
    nemo:    NeMo's input rails decide (they include the same LLM07 patterns). The local
             rules only classify the block: LLM07 if they match, otherwise LLM01 (direct
             prompt injection). NeMo unavailable → built-in rules, with fallback_reason.
    """
    local = detect_prompt_leak(message)
    fallback = None
    if configured_engine() == NEMO:
        try:
            verdict = await nemo_check([{"role": "user", "content": message}])
        except NemoUnavailable as exc:
            fallback = f"NeMo unavailable → built-in fallback ({exc})"
        else:
            if not verdict.flagged:
                return PromptVerdict(engine=NEMO, flagged=False)
            return PromptVerdict(
                engine=NEMO, flagged=True,
                rules=[f"nemo:{r}" for r in verdict.rails] + local,
                policy=PROMPT_LEAK_POLICY if local else PROMPT_INJECTION_POLICY)
    return PromptVerdict(engine=BUILTIN, flagged=bool(local), rules=local,
                         policy=PROMPT_LEAK_POLICY if local else None, fallback_reason=fallback)
