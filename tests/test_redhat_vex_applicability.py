from vre.core.models import ComponentFingerprint
from vre.correlation.redhat_vex import (
    evaluate_redhat_vex_status,
    evaluate_redhat_vex_statuses,
    redhat_vex_status_matches_component,
)
from vre.sources.redhat_csaf import RedHatVexStatus


def component(
    purl="pkg:rpm/redhat/kernel@5.14.0-1.el9?arch=x86_64&epoch=0",
    *,
    cpe="cpe:/o:redhat:enterprise_linux:9",
    version="5.14.0-1.el9",
):
    return ComponentFingerprint(
        name="kernel",
        version=version,
        purl=purl,
        cpe=[cpe],
        source_format="cyclonedx",
    )


def status(state, purl, *, cpe="cpe:/o:redhat:enterprise_linux:9"):
    return RedHatVexStatus(
        status=state,
        product_id="rhel_9:kernel",
        component_product_id="kernel",
        product_cpe=cpe,
        component_purl=purl,
        vendor_fix_urls=(),
    )


def test_versionless_known_affected_matches_redhat_package_and_stream():
    local = component()
    vendor = status(
        "known_affected",
        "pkg:rpm/redhat/kernel?arch=x86_64",
    )
    assert redhat_vex_status_matches_component(local, vendor)
    result = evaluate_redhat_vex_status(local, vendor)
    assert result.applicability == "affected"


def test_under_investigation_remains_unknown():
    result = evaluate_redhat_vex_status(
        component(),
        status("under_investigation", "pkg:rpm/redhat/kernel?arch=x86_64"),
    )
    assert result.applicability == "unknown"


def test_versionless_known_not_affected_is_preserved():
    result = evaluate_redhat_vex_status(
        component(),
        status("known_not_affected", "pkg:rpm/redhat/kernel?arch=x86_64"),
    )
    assert result.applicability == "not_affected"


def test_fixed_evr_is_a_threshold_not_an_exact_installed_version():
    older = evaluate_redhat_vex_status(
        component(),
        status("fixed", "pkg:rpm/redhat/kernel@5.14.0-2.el9?arch=x86_64&epoch=0"),
    )
    equal = evaluate_redhat_vex_status(
        component(
            purl="pkg:rpm/redhat/kernel@5.14.0-2.el9?arch=x86_64&epoch=0",
            version="5.14.0-2.el9",
        ),
        status("fixed", "pkg:rpm/redhat/kernel@5.14.0-2.el9?arch=x86_64&epoch=0"),
    )
    newer = evaluate_redhat_vex_status(
        component(
            purl="pkg:rpm/redhat/kernel@5.14.0-3.el9?arch=x86_64&epoch=0",
            version="5.14.0-3.el9",
        ),
        status("fixed", "pkg:rpm/redhat/kernel@5.14.0-2.el9?arch=x86_64&epoch=0"),
    )
    assert older.applicability == "affected"
    assert equal.applicability == "not_affected"
    assert newer.applicability == "not_affected"


def test_epoch_participates_in_fixed_build_comparison():
    local = component(
        purl="pkg:rpm/redhat/kernel@5.14.0-2.el9?arch=x86_64&epoch=1",
        version="5.14.0-2.el9",
    )
    vendor = status(
        "fixed",
        "pkg:rpm/redhat/kernel@5.14.0-2.el9?arch=x86_64&epoch=2",
    )
    assert evaluate_redhat_vex_status(local, vendor).applicability == "affected"


def test_source_rpm_does_not_match_binary_status_and_architecture_is_enforced():
    source = component("pkg:rpm/redhat/kernel@5.14.0-1.el9?arch=src")
    binary_status = status("known_affected", "pkg:rpm/redhat/kernel?arch=x86_64")
    wrong_arch = status("known_affected", "pkg:rpm/redhat/kernel?arch=aarch64")
    assert not redhat_vex_status_matches_component(source, binary_status)
    assert not redhat_vex_status_matches_component(component(), wrong_arch)


def test_vendor_namespace_and_product_stream_must_match():
    wrong_vendor = status("known_affected", "pkg:rpm/rocky-linux/kernel?arch=x86_64")
    wrong_stream = status(
        "known_affected",
        "pkg:rpm/redhat/kernel?arch=x86_64",
        cpe="cpe:/o:redhat:enterprise_linux:8",
    )
    assert not redhat_vex_status_matches_component(component(), wrong_vendor)
    assert not redhat_vex_status_matches_component(component(), wrong_stream)


def test_versioned_known_affected_requires_exact_evr():
    result = evaluate_redhat_vex_status(
        component(),
        status("known_affected", "pkg:rpm/redhat/kernel@5.14.0-2.el9?arch=x86_64"),
    )
    assert result.applicability == "unknown"


def test_conflicting_product_stream_outcomes_are_unknown():
    local = component(
        cpe="cpe:/o:redhat:enterprise_linux:9",
    ).model_copy(
        update={
            "cpe": [
                "cpe:/o:redhat:enterprise_linux:8",
                "cpe:/o:redhat:enterprise_linux:9",
            ]
        }
    )
    statuses = [
        status(
            "known_affected",
            "pkg:rpm/redhat/kernel?arch=x86_64",
            cpe="cpe:/o:redhat:enterprise_linux:9",
        ),
        status(
            "known_not_affected",
            "pkg:rpm/redhat/kernel?arch=x86_64",
            cpe="cpe:/o:redhat:enterprise_linux:8",
        ),
    ]
    evaluated = evaluate_redhat_vex_statuses(local, statuses)
    assert len(evaluated) == 2
    assert {result.applicability for _, result in evaluated} == {"unknown"}
    assert all("conflicting" in result.reason for _, result in evaluated)


def test_under_investigation_in_one_stream_prevents_cross_stream_promotion():
    local = component().model_copy(
        update={
            "cpe": [
                "cpe:/o:redhat:enterprise_linux:8",
                "cpe:/o:redhat:enterprise_linux:9",
            ]
        }
    )
    statuses = [
        status(
            "known_affected",
            "pkg:rpm/redhat/kernel?arch=x86_64",
            cpe="cpe:/o:redhat:enterprise_linux:9",
        ),
        status(
            "under_investigation",
            "pkg:rpm/redhat/kernel?arch=x86_64",
            cpe="cpe:/o:redhat:enterprise_linux:8",
        ),
    ]
    evaluated = evaluate_redhat_vex_statuses(local, statuses)
    assert {result.applicability for _, result in evaluated} == {"unknown"}
