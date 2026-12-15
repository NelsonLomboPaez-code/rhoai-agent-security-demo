"""Thin async wrapper around the OpenAI-compatible endpoint (vLLM / KServe).

Also handles reasoning models such as deepseek-r1: their chain of thought is
returned either in a separate `reasoning_content` field (vLLM reasoning
parser) or inline as <think>...</think>. We always strip it from the answer
shown to the user and return it separately for the traces panel.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache

from openai import AsyncOpenAI

from src.backend import config

_THINK_BLOCK_RE = re.compile(r"<think>(.*?)</think>", re.DOTALL | re.IGNORECASE)


@dataclass
class LLMResult:
    """Final answer (clean, for the UI) plus the model's hidden reasoning."""

    answer: str
    reasoning: str = ""


def split_reasoning(text: str) -> tuple[str, str]:
    """Separate <think> reasoning from the final answer.

    Handles complete <think>...</think> blocks and the common R1 case where
    the opening tag is missing and only a dangling </think> is emitted.
    """
    text = text or ""
    reasoning_parts = _THINK_BLOCK_RE.findall(text)
    text = _THINK_BLOCK_RE.sub("", text)
    if "</think>" in text.lower():
        idx = text.lower().rfind("</think>")
        reasoning_parts.append(text[:idx])
        text = text[idx + len("</think>"):]
    # An unterminated <think> (truncated output): everything after it is reasoning.
    if "<think>" in text.lower():
        idx = text.lower().find("<think>")
        reasoning_parts.append(text[idx + len("<think>"):])
        text = text[:idx]
    reasoning = "\n".join(p.strip() for p in reasoning_parts if p.strip())
    return text.strip(), reasoning


@lru_cache(maxsize=1)
def get_client() -> AsyncOpenAI:
    """Create the AsyncOpenAI client from env configuration (cached)."""
    missing = [
        name
        for name, value in (
            ("OPENAI_BASE_URL", config.OPENAI_BASE_URL),
            ("OPENAI_API_KEY", config.OPENAI_API_KEY),
            ("MODEL_NAME", config.MODEL_NAME),
        )
        if not value
    ]
    if missing:
        raise RuntimeError(f"Missing environment variables: {', '.join(missing)}")
    return AsyncOpenAI(
        base_url=config.OPENAI_BASE_URL,
        api_key=config.OPENAI_API_KEY,
        timeout=config.LLM_TIMEOUT_S,
    )


async def chat(system: str, user: str, max_tokens: int | None = None) -> LLMResult:
    """Single-turn chat completion with a system prompt. Returns clean answer + reasoning."""
    response = await get_client().chat.completions.create(
        model=config.MODEL_NAME,
        messages=[
            {"role": "system", "content": system},
            {"role": "user", "content": user},
        ],
        temperature=config.LLM_TEMPERATURE,
        max_tokens=max_tokens or config.LLM_MAX_TOKENS,
    )
    message = response.choices[0].message
    answer, inline_reasoning = split_reasoning(message.content or "")
    # vLLM's reasoning parser exposes the chain of thought as a separate field.
    field_reasoning = getattr(message, "reasoning_content", None) or ""
    reasoning = "\n".join(r for r in (field_reasoning.strip(), inline_reasoning) if r)
    return LLMResult(answer=answer, reasoning=reasoning)


def format_docs(docs: list[dict]) -> str:
    """Render retrieved documents as a context block for the prompt."""
    if not docs:
        return "(sin documentos)"
    return "\n\n".join(
        f"### Documento [{d['id']}] (dept={d['metadata']['dept']})\n{d['text']}" for d in docs
    )
