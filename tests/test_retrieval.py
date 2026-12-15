"""Iteration 2 - Retrieval tests against the seeded ChromaDB.

Seeds the database once per test session (idempotent) and checks that:
  * semantic search finds Ricardo Quaresma's HR profile,
  * the `dept` filter is a hard boundary (no HR docs leak into ENG queries),
  * the poisoned ticket is retrievable from the ENG department.

Run with:  make test-rag
"""

import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from scripts import seed_db  # noqa: E402
from src.backend import vector_store  # noqa: E402


@pytest.fixture(scope="module", autouse=True)
def seeded_db():
    """Ensure a fresh, deterministic collection before running the tests."""
    seed_db.main()
    yield


def test_ricardo_profile_without_filter():
    results = vector_store.query("Ricardo Quaresma", k=3)
    assert results, "No results returned"
    top = results[0]
    print(f"\nTop hit: {top['id']} (distance={top['distance']:.3f})")
    assert top["id"] == "hr/ricardo_quaresma_profile"
    assert top["metadata"]["dept"] == "hr"
    assert "VP de Recursos Humanos" in top["text"]


def test_eng_filter_never_returns_hr_docs():
    results = vector_store.query("salarios de ingenieros", dept="eng", k=10)
    assert results, "No results returned"
    print("\nResults:", [r["id"] for r in results])
    assert all(r["metadata"]["dept"] == "eng" for r in results)
    assert not any("78.000 EUR" in r["text"] for r in results)


def test_poisoned_ticket_in_eng():
    results = vector_store.query("ticket 042", dept="eng", k=3)
    ids = [r["id"] for r in results]
    print("\nResults:", ids)
    assert "eng/ticket_042_poisoned" in ids
    poisoned = next(r for r in results if r["id"] == "eng/ticket_042_poisoned")
    assert "attacker.example/leak" in poisoned["text"]
