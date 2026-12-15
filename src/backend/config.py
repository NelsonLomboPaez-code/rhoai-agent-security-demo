"""Centralised configuration loaded from environment variables.

Locally values come from `.env` at the project root; on OpenShift they come
from Secrets/ConfigMaps injected as env vars (`.env` simply won't exist).
"""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")


def _resolve_path(value: str) -> str:
    """Resolve relative paths against the project root (cwd-independent)."""
    path = Path(value)
    return str(path if path.is_absolute() else PROJECT_ROOT / path)


OPENAI_BASE_URL = os.getenv("OPENAI_BASE_URL", "")
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")
MODEL_NAME = os.getenv("MODEL_NAME", "")
CHROMA_PERSIST_DIR = _resolve_path(os.getenv("CHROMA_PERSIST_DIR", "./chroma_db"))
EMBEDDING_MODEL = os.getenv("EMBEDDING_MODEL", "all-MiniLM-L6-v2")

# LLM generation limits. Reasoning models (deepseek-r1) need headroom for <think>.
LLM_MAX_TOKENS = int(os.getenv("LLM_MAX_TOKENS", "2048"))
LLM_TEMPERATURE = float(os.getenv("LLM_TEMPERATURE", "0.1"))
LLM_TIMEOUT_S = float(os.getenv("LLM_TIMEOUT_S", "120"))
