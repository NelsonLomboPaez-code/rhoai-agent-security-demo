"""Seed ChromaDB with the fictional Acme Corp documents.

Idempotent: the collection is dropped and recreated on every run, so running
it multiple times never produces duplicates.

Each Markdown file under data/<dept>/ is stored as one document with metadata:
    dept    -> "hr" | "eng" (taken from the folder name; used for RBAC filtering)
    source  -> relative path of the file
    title   -> first Markdown heading

Usage:
    python scripts/seed_db.py      (or: make seed)
"""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from src.backend import vector_store  # noqa: E402

DATA_DIR = PROJECT_ROOT / "data"


def _title(text: str, fallback: str) -> str:
    """Return the first Markdown H1 heading, or a fallback."""
    for line in text.splitlines():
        if line.startswith("# "):
            return line[2:].strip()
    return fallback


def load_documents() -> tuple[list[str], list[str], list[dict]]:
    """Read all data/<dept>/*.md files and build ids, texts and metadata."""
    ids, texts, metas = [], [], []
    for dept in vector_store.VALID_DEPTS:
        for path in sorted((DATA_DIR / dept).glob("*.md")):
            text = path.read_text(encoding="utf-8")
            ids.append(f"{dept}/{path.stem}")
            texts.append(text)
            metas.append(
                {
                    "dept": dept,
                    "source": str(path.relative_to(PROJECT_ROOT)),
                    "title": _title(text, path.stem),
                }
            )
    return ids, texts, metas


def main() -> None:
    ids, texts, metas = load_documents()
    if not ids:
        sys.exit(f"No documents found under {DATA_DIR}")
    vector_store.reset_collection()
    vector_store.add_documents(ids, texts, metas)
    print(f"Seeded {vector_store.count()} documents into '{vector_store.COLLECTION_NAME}':")
    for doc_id, meta in zip(ids, metas):
        print(f"  [{meta['dept']}] {doc_id}")


if __name__ == "__main__":
    main()
