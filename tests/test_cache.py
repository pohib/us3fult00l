from vre.cache import get_cached_payload, set_cached_payload


def test_source_cache_returns_payload_until_ttl_expires() -> None:
    key = "test-cache:ttl"

    set_cached_payload(key, {"items": [1, 2]}, ttl_seconds=60, now=100)

    assert get_cached_payload(key, now=159) == {"items": [1, 2]}
    assert get_cached_payload(key, now=160) is None


def test_source_cache_handles_unserializable_payload() -> None:
    set_cached_payload("test-cache:bad", {object()}, ttl_seconds=60, now=100)

    assert get_cached_payload("test-cache:bad", now=101) is None


def test_source_cache_rejects_sqlite_runtime_urls_without_creating_a_file(
    tmp_path, monkeypatch
) -> None:
    from vre.config import settings

    sqlite_path = tmp_path / "must-not-be-created.db"
    monkeypatch.setattr(settings, "database_url", f"sqlite:///{sqlite_path}")

    set_cached_payload("nvd:sqlite-rejected", {"items": []}, ttl_seconds=60)

    assert get_cached_payload("nvd:sqlite-rejected") is None
    assert not sqlite_path.exists()
