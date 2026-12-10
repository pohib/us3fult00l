from vre.correlation.cpe import (
    cpe_match_result,
    evaluate_cpe_match,
    parse_cpe23,
    to_cpe23,
)


def test_convert_legacy_cpe_to_cpe23() -> None:
    assert to_cpe23("cpe:/a:openbsd:openssh:9.3p1") == (
        "cpe:2.3:a:openbsd:openssh:9.3p1:*:*:*:*:*:*:*"
    )


def test_reject_ambiguous_cpe_values() -> None:
    assert to_cpe23("cpe:/a:vendor:product:*") is None
    assert to_cpe23("not-a-cpe") is None
    assert parse_cpe23("cpe:2.3:a:vendor:product") is None


def test_parse_cpe23_preserves_escaped_colon() -> None:
    parsed = parse_cpe23(r"cpe:2.3:a:vendor:product:1.0:edition\:blue:*:*:*:*:*:*")
    assert parsed is not None
    assert parsed[4] == r"edition\:blue"


def test_match_exact_cpe_and_any_attributes() -> None:
    target = "cpe:2.3:a:openbsd:openssh:9.3:*:*:*:*:*:*:*"
    criteria = "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"
    assert cpe_match_result(criteria, target) is True


def test_reject_different_product() -> None:
    target = "cpe:2.3:a:openbsd:openssh:9.3:*:*:*:*:*:*:*"
    criteria = "cpe:2.3:a:openbsd:dropbear:*:*:*:*:*:*:*:*"
    assert cpe_match_result(criteria, target) is False


def test_version_start_including_and_end_excluding() -> None:
    criteria = "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*"
    assert cpe_match_result(
        criteria,
        "cpe:2.3:a:vendor:product:2.4:*:*:*:*:*:*:*",
        version_start_including="2.0",
        version_end_excluding="3.0",
    ) is True
    assert cpe_match_result(
        criteria,
        "cpe:2.3:a:vendor:product:1.9:*:*:*:*:*:*:*",
        version_start_including="2.0",
        version_end_excluding="3.0",
    ) is False
    assert cpe_match_result(
        criteria,
        "cpe:2.3:a:vendor:product:3.0:*:*:*:*:*:*:*",
        version_start_including="2.0",
        version_end_excluding="3.0",
    ) is False


def test_version_exclusive_and_inclusive_boundaries() -> None:
    criteria = "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*"
    target = "cpe:2.3:a:vendor:product:2.0:*:*:*:*:*:*:*"
    assert cpe_match_result(
        criteria, target, version_start_excluding="2.0"
    ) is False
    assert cpe_match_result(
        criteria, target, version_end_including="2.0"
    ) is True


def test_vendor_specific_versions_remain_unknown_for_ranges() -> None:
    criteria = "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"
    target = "cpe:2.3:a:openbsd:openssh:9.3p1:*:*:*:*:*:*:*"
    assert cpe_match_result(
        criteria, target, version_start_including="9.0"
    ) is None


def test_evaluate_nvd_match_object() -> None:
    match = {
        "criteria": "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
        "versionStartIncluding": "1.0",
        "versionEndExcluding": "2.0",
        "vulnerable": True,
    }
    target = "cpe:2.3:a:vendor:product:1.5:*:*:*:*:*:*:*"
    assert evaluate_cpe_match(match, target) is True



def test_collect_nvd_criterion_results_without_claiming_full_configuration() -> None:
    from vre.correlation.cpe import collect_cpe_match_results

    configurations = [
        {
            "nodes": [
                {
                    "operator": "AND",
                    "cpeMatch": [
                        {
                            "criteria": "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
                            "versionStartIncluding": "1.0",
                            "versionEndExcluding": "2.0",
                            "vulnerable": True,
                        },
                        {
                            "criteria": "cpe:2.3:o:vendor:os:*:*:*:*:*:*:*:*",
                            "vulnerable": False,
                        },
                    ],
                }
            ]
        }
    ]
    target = "cpe:2.3:a:vendor:product:1.5:*:*:*:*:*:*:*"
    matches = collect_cpe_match_results(configurations, target)

    assert matches == [
        (
            "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
            True,
            True,
        )
    ]



def test_nvd_configuration_and_requires_all_components() -> None:
    from vre.correlation.cpe import evaluate_nvd_configurations

    configurations = [{
        "nodes": [{
            "operator": "AND",
            "cpeMatch": [
                {
                    "criteria": "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
                    "vulnerable": True,
                },
                {
                    "criteria": "cpe:2.3:o:vendor:os:*:*:*:*:*:*:*:*",
                    "vulnerable": False,
                },
            ],
        }]
    }]
    app = "cpe:2.3:a:vendor:product:1.5:*:*:*:*:*:*:*"
    os_cpe = "cpe:2.3:o:vendor:os:10:*:*:*:*:*:*:*"

    assert evaluate_nvd_configurations(
        configurations, [app, os_cpe], inventory_complete=True
    ) is True
    assert evaluate_nvd_configurations(
        configurations, [app], inventory_complete=False
    ) is None
    assert evaluate_nvd_configurations(
        configurations, [app], inventory_complete=True
    ) is False


def test_nvd_configuration_or_accepts_one_matching_alternative() -> None:
    from vre.correlation.cpe import evaluate_nvd_configurations

    configurations = [{
        "nodes": [{
            "operator": "OR",
            "cpeMatch": [
                {
                    "criteria": "cpe:2.3:a:vendor:product_a:*:*:*:*:*:*:*:*",
                    "vulnerable": True,
                },
                {
                    "criteria": "cpe:2.3:a:vendor:product_b:*:*:*:*:*:*:*:*",
                    "vulnerable": True,
                },
            ],
        }]
    }]
    target = "cpe:2.3:a:vendor:product_a:1.0:*:*:*:*:*:*:*"
    assert evaluate_nvd_configurations(
        configurations, [target], inventory_complete=True
    ) is True


def test_nvd_configuration_negation_uses_three_valued_logic() -> None:
    from vre.correlation.cpe import evaluate_nvd_configurations

    configurations = [{
        "nodes": [{
            "operator": "OR",
            "negate": True,
            "cpeMatch": [{
                "criteria": "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
                "vulnerable": True,
            }],
        }]
    }]
    target = "cpe:2.3:a:vendor:other:1.0:*:*:*:*:*:*:*"
    assert evaluate_nvd_configurations(
        configurations, [target], inventory_complete=True
    ) is True
    assert evaluate_nvd_configurations(
        configurations, [target], inventory_complete=False
    ) is None


def test_nested_nvd_configuration_nodes() -> None:
    from vre.correlation.cpe import evaluate_nvd_configurations

    configurations = [{
        "nodes": [{
            "operator": "AND",
            "cpeMatch": [{
                "criteria": "cpe:2.3:a:vendor:product:*:*:*:*:*:*:*:*",
                "vulnerable": True,
            }],
            "children": [{
                "operator": "OR",
                "cpeMatch": [{
                    "criteria": "cpe:2.3:o:vendor:os_a:*:*:*:*:*:*:*:*",
                    "vulnerable": False,
                }, {
                    "criteria": "cpe:2.3:o:vendor:os_b:*:*:*:*:*:*:*:*",
                    "vulnerable": False,
                }],
            }],
        }]
    }]
    target = [
        "cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*",
        "cpe:2.3:o:vendor:os_b:10:*:*:*:*:*:*:*",
    ]
    assert evaluate_nvd_configurations(
        configurations, target, inventory_complete=True
    ) is True
