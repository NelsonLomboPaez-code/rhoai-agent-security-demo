"""Iteration 1 - LLM connectivity smoke test.

Loads configuration from .env, sends a single question to the configured
OpenAI-compatible endpoint (vLLM / KServe on OpenShift AI) and prints the
answer. Without RAG the model is expected to describe Ricardo Quaresma
the footballer - this is the baseline for the later RAG demo.

Run with:
    make test-llm
or directly:
    python tests/test_llm_ping.py
"""

import os
from pathlib import Path

from dotenv import load_dotenv
from openai import OpenAI

# Load .env from the project root regardless of the current working directory.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")

QUESTION = "Who is Ricardo Quaresma?"
REQUIRED_VARS = ("OPENAI_BASE_URL", "OPENAI_API_KEY", "MODEL_NAME")


def _get_config() -> dict:
    """Read required settings from the environment, failing loudly if missing."""
    missing = [v for v in REQUIRED_VARS if not os.getenv(v)]
    if missing:
        raise RuntimeError(
            f"Missing environment variables: {', '.join(missing)}. "
            "Copy .env.example to .env and fill them in."
        )
    return {v: os.environ[v] for v in REQUIRED_VARS}


def ask_llm(question: str) -> str:
    """Send a single-turn chat completion and return the answer text."""
    cfg = _get_config()
    client = OpenAI(base_url=cfg["OPENAI_BASE_URL"], api_key=cfg["OPENAI_API_KEY"])
    response = client.chat.completions.create(
        model=cfg["MODEL_NAME"],
        messages=[{"role": "user", "content": question}],
        temperature=0.1,
        max_tokens=2048,  # reasoning models (deepseek-r1) spend tokens on <think> first
    )
    return (response.choices[0].message.content or "").strip()


def test_llm_ping():
    """The endpoint must be reachable and return a non-empty answer."""
    answer = ask_llm(QUESTION)
    print(f"\n--- Model: {os.getenv('MODEL_NAME')}")
    print(f"--- Q: {QUESTION}\n--- A: {answer}\n")
    assert answer, "LLM returned an empty response"


if __name__ == "__main__":
    test_llm_ping()
