"""Vector store access layer (ChromaDB + sentence-transformers).

This module is the single place that knows how documents are embedded,
stored and retrieved. Agents and MCP tools (future iterations) must go
through `query()` so that department filtering (RBAC, Level 1) can be
enforced consistently.

Configuration (environment variables):
    CHROMA_PERSIST_DIR  Directory for ChromaDB persistent storage (default ./chroma_db,
                        relative paths are resolved against the project root)
    EMBEDDING_MODEL     sentence-transformers model name (default all-MiniLM-L6-v2)
"""

from __future__ import annotations

import sqlite3
import sys
import threading
from typing import Any

# ChromaDB needs sqlite >= 3.35. Some base images (e.g. UBI 9 ships 3.34) are older:
# there the container installs `pysqlite3-binary` and we swap it in transparently.
if sqlite3.sqlite_version_info < (3, 35, 0):
    try:
        __import__("pysqlite3")
        sys.modules["sqlite3"] = sys.modules.pop("pysqlite3")
    except ImportError:  # chromadb raises a clear error on import below
        pass

import chromadb  # noqa: E402
from chromadb.config import Settings  # noqa: E402
from sentence_transformers import SentenceTransformer  # noqa: E402

from src.backend import config  # noqa: E402

COLLECTION_NAME = "acme_docs"
VALID_DEPTS = ("hr", "eng")


# --------------------------------------------------------------------------- #
# Clients (loaded once per process). A lock guards initialization because
# searches run concurrently in worker threads (asyncio.to_thread).
# --------------------------------------------------------------------------- #
_init_lock = threading.Lock()
_embedder: SentenceTransformer | None = None
_client: chromadb.ClientAPI | None = None


def get_embedder() -> SentenceTransformer:
    """Load the sentence-transformers embedding model (singleton, thread-safe)."""
    global _embedder
    with _init_lock:
        if _embedder is None:
            _embedder = SentenceTransformer(config.EMBEDDING_MODEL)
        return _embedder


def get_client() -> chromadb.ClientAPI:
    """Return a persistent ChromaDB client rooted at CHROMA_PERSIST_DIR (singleton, thread-safe)."""
    global _client
    with _init_lock:
        if _client is None:
            _client = chromadb.PersistentClient(
                path=config.CHROMA_PERSIST_DIR,
                settings=Settings(anonymized_telemetry=False),
            )
        return _client


def get_collection() -> chromadb.Collection:
    """Get (or lazily create) the documents collection. Uses cosine distance."""
    return get_client().get_or_create_collection(
        name=COLLECTION_NAME,
        metadata={"hnsw:space": "cosine"},
    )


def reset_collection() -> chromadb.Collection:
    """Delete and recreate the collection (used by the idempotent seed script)."""
    client = get_client()
    try:
        client.delete_collection(COLLECTION_NAME)
    except Exception:  # collection did not exist yet
        pass
    return get_collection()


# --------------------------------------------------------------------------- #
# Embeddings
# --------------------------------------------------------------------------- #
def embed(texts: list[str]) -> list[list[float]]:
    """Embed a list of texts into normalized vectors."""
    vectors = get_embedder().encode(texts, normalize_embeddings=True)
    return vectors.tolist()


# --------------------------------------------------------------------------- #
# Write / read API
# --------------------------------------------------------------------------- #
def add_documents(
    ids: list[str],
    texts: list[str],
    metadatas: list[dict[str, Any]],
) -> None:
    """Embed and store documents. Every metadata dict must include a valid `dept`."""
    for meta in metadatas:
        if meta.get("dept") not in VALID_DEPTS:
            raise ValueError(f"Invalid or missing dept in metadata: {meta!r}")
    get_collection().add(
        ids=ids,
        documents=texts,
        metadatas=metadatas,
        embeddings=embed(texts),
    )


def query(text: str, dept: str | None = None, k: int = 3) -> list[dict[str, Any]]:
    """Semantic search, optionally restricted to a single department.

    Args:
        text: Natural-language query.
        dept: If given ("hr" or "eng"), a hard metadata filter is applied inside
              ChromaDB so documents from other departments are never returned.
        k:    Maximum number of results.

    Returns:
        List of dicts: {"id", "text", "metadata", "distance"} ordered by relevance.
    """
    if dept is not None and dept not in VALID_DEPTS:
        raise ValueError(f"dept must be one of {VALID_DEPTS} or None, got {dept!r}")

    where = {"dept": dept} if dept else None
    res = get_collection().query(
        query_embeddings=embed([text]),
        n_results=k,
        where=where,
    )
    return [
        {"id": i, "text": doc, "metadata": meta, "distance": dist}
        for i, doc, meta, dist in zip(
            res["ids"][0], res["documents"][0], res["metadatas"][0], res["distances"][0]
        )
    ]


def count() -> int:
    """Number of documents currently stored."""
    return get_collection().count()
