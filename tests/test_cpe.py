from vre.correlation.cpe import to_cpe23


def test_convert_legacy_cpe_to_cpe23() -> None:
    assert to_cpe23("cpe:/a:openbsd:openssh:9.3p1") == (
        "cpe:2.3:a:openbsd:openssh:9.3p1:*:*:*:*:*:*:*"
    )


def test_reject_ambiguous_cpe_values() -> None:
    assert to_cpe23("cpe:/a:vendor:product:*") is None
    assert to_cpe23("not-a-cpe") is None
