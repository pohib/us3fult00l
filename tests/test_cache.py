from vre.cache import get_cached_payload, set_cached_payload


def test_source_cache_returns_payload_until_ttl_expires(tmp_path, monkeypatch) -> None:
    from vre.config import settings

    monkeypatch.setattr(settings, "database_url", f"sqlite:///{tmp_path / 'cache.db'}")
    set_cached_payload("nvd:test", {"items": [1, 2]}, ttl_seconds=60, now=100)

    assert get_cached_payload("nvd:test", now=159) == {"items": [1, 2]}
    assert get_cached_payload("nvd:test", now=160) is None


def test_source_cache_handles_unserializable_payload(tmp_path, monkeypatch) -> None:
    from vre.config import settings

    monkeypatch.setattr(settings, "database_url", f"sqlite:///{tmp_path / 'cache.db'}")
    set_cached_payload("nvd:bad", {object()}, ttl_seconds=60, now=100)

    assert get_cached_payload("nvd:bad", now=101) is None
