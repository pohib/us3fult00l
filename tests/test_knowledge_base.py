from pathlib import Path

from vre.knowledge_base import KnowledgeBase, KnowledgeBaseError


def test_default_knowledge_base_is_available_in_source_checkout() -> None:
    knowledge_base = KnowledgeBase()
    assert (knowledge_base.root / "KB-INDEX.md").is_file()
    assert (knowledge_base.root / "00-KB-Core" / "COMMAND-GENERATION.md").is_file()


def test_search_finds_core_article_and_returns_deterministic_order() -> None:
    knowledge_base = KnowledgeBase()
    first = knowledge_base.search("deterministic command generation", limit=10)
    second = knowledge_base.search("deterministic command generation", limit=10)

    assert first == second
    assert first
    assert first[0]["kb_id"] == "aptt.core.command-generation"


def test_show_by_id_and_relative_path_returns_same_article() -> None:
    knowledge_base = KnowledgeBase()
    by_id = knowledge_base.show("aptt.core.evidence-collection")
    by_path = knowledge_base.show("00-KB-Core/EVIDENCE-COLLECTION.md")

    assert by_id == by_path
    assert "provenance" in by_id.title.casefold()


def test_sources_are_read_from_article_front_matter() -> None:
    knowledge_base = KnowledgeBase()
    sources = knowledge_base.sources("aptt.core.command-generation")

    assert sources
    assert sources[0]["publisher"] == "NIST"
    assert sources[0]["url"] == "https://csrc.nist.gov/pubs/sp/800/115/final"


def test_corpus_metadata_and_local_links_validate() -> None:
    knowledge_base = KnowledgeBase()
    assert knowledge_base.validate() == []


def test_search_rejects_empty_query_and_invalid_limit() -> None:
    knowledge_base = KnowledgeBase()
    import pytest

    with pytest.raises(KnowledgeBaseError, match="at least one term"):
        knowledge_base.search("  ")
    with pytest.raises(KnowledgeBaseError, match="between 1 and 200"):
        knowledge_base.search("nmap", limit=0)


def test_configured_kb_path_must_exist(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("APTT_KB_PATH", str(tmp_path / "missing"))
    import pytest

    with pytest.raises(KnowledgeBaseError, match="does not exist"):
        KnowledgeBase()


def test_validation_rejects_local_links_escaping_kb_root(tmp_path: Path) -> None:
    root = tmp_path / "knowledge-base"
    root.mkdir()
    (root / "README.md").write_text(
        "# Test KB\\n\\n[escape](../../outside.md)\\n",
        encoding="utf-8",
    )

    errors = KnowledgeBase(root).validate()

    assert any("escapes KB root" in item["error"] for item in errors)
