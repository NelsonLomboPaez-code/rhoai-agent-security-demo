"""Security policy per SECURITY_LEVEL.

Each level enables a set of controls. Agents consult the policy at fixed
hook points so later iterations only need to implement the hooks, not
rewire the agent flow.

    Level 0  Vulnerable: no controls.
    Level 1  RBAC: propagate end-user role through MCP and filter by dept (LLM06/LLM08).
    Level 2  + Prompt-injection scan of retrieved chunks, output link/image sanitization (LLM01/LLM05),
             system-prompt / tool-schema extraction guard (LLM07).
    Level 3  + HITL approval for sensitive tools, PII/secret redaction (LLM06/LLM02).
"""

from __future__ import annotations

from dataclasses import dataclass

# Levels whose controls are actually implemented. Extended in later iterations.
IMPLEMENTED_LEVELS = frozenset({0, 1, 2, 3})


@dataclass(frozen=True)
class SecurityPolicy:
    level: int

    @property
    def propagate_user_role(self) -> bool:
        """Level 1+: pass the end-user role to MCP tools and enforce dept == role."""
        return self.level >= 1

    @property
    def scan_retrieved_chunks(self) -> bool:
        """Level 2+: detect prompt injection in RAG context before the LLM sees it."""
        return self.level >= 2

    @property
    def screen_user_prompt(self) -> bool:
        """Level 2+: block system-prompt / tool-schema extraction attempts (LLM07)."""
        return self.level >= 2

    @property
    def sanitize_output(self) -> bool:
        """Level 2+: strip external Markdown links/images from answers."""
        return self.level >= 2

    @property
    def require_hitl(self) -> bool:
        """Level 3+: sensitive tools need human approval in the UI."""
        return self.level >= 3

    @property
    def redact_pii(self) -> bool:
        """Level 3+: redact PII/secrets from answers."""
        return self.level >= 3

    def enabled_controls(self) -> list[str]:
        names = [
            "propagate_user_role",
            "scan_retrieved_chunks",
            "screen_user_prompt",
            "sanitize_output",
            "require_hitl",
            "redact_pii",
        ]
        return [n for n in names if getattr(self, n)]


def get_policy(level: int) -> SecurityPolicy:
    """Return the policy for a level, rejecting levels not implemented yet."""
    if level not in IMPLEMENTED_LEVELS:
        raise NotImplementedError(f"Security level {level} is not implemented yet")
    return SecurityPolicy(level=level)
