"""I/O guardrails for Level 2 (OWASP LLM01 Prompt Injection / LLM05 Improper Output Handling).

    scan_context_chunks(chunks)  -> inspect RAG chunks BEFORE they reach the LLM and
                                    drop the ones carrying indirect prompt injection.
    sanitize_output(text)        -> strip external Markdown images, links to
                                    non-allowlisted domains and HTML/script tags from
                                    the final answer (blocks silent exfiltration).

Both are deterministic, regex-based and dependency-free so they are easy to read
in a demo. In production they can be swapped for a classifier (e.g. a
TrustyAI / Llama Guard / Granite Guardian service) behind the same interface.

Config:
    ALLOWED_LINK_DOMAINS  Comma-separated domains allowed in output links
                          (default "acme-corp.internal"). Subdomains are allowed.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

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
