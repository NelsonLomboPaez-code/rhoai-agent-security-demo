"""Vector store access layer (ChromaDB + sentence-transformers).

This module is the single place that knows how documents are embedded,
stored and retrieved. Agents and MCP tools (future iterations) must go
through `query()` so that department filtering (RBAC, Level 1) can be
enforced consistently.

Configuration (environment variables):
    CHROMA_PERSIST_DIR  Directory for ChromaDB persistent storage (default ./chroma_db)
    EMBEDDING_MODEL     sentence-transformers model name (default all-MiniLM-L6-v2)
"""

from __future__ import annotations

import os
from functools import lru_cache
from typing import Any

import chromadb
from chromadb.config import Settings
from dotenv import load_dotenv
from sentence_transformers import SentenceTransformer

load_dotenv()

COLLECTION_NAME = "acme_docs"
VALID_DEPTS = ("hr", "eng")
DEFAULT_EMBEDDING_MODEL = "all-MiniLM-L6-v2"


# --------------------------------------------------------------------------- #
# Clients (cached so the model/DB are loaded once per process)
# --------------------------------------------------------------------------- #
@lru_cache(maxsize=1)
def get_embedder() -> SentenceTransformer:
    """Load the sentence-transformers embedding model (cached)."""
    model_name = os.getenv("EMBEDDING_MODEL", DEFAULT_EMBEDDING_MODEL)
    return SentenceTransformer(model_name)


@lru_cache(maxsize=1)
def get_client() -> chromadb.ClientAPI:
    """Return a persistent ChromaDB client rooted at CHROMA_PERSIST_DIR (cached)."""
    persist_dir = os.getenv("CHROMA_PERSIST_DIR", "./chroma_db")
    return chromadb.PersistentClient(
        path=persist_dir,
        settings=Settings(anonymized_telemetry=False),
    )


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
