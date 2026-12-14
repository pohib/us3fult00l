from __future__ import annotations

from vre.poc_engine import (
    add_poc_revision,
    create_poc,
    get_poc,
    list_poc_revisions,
    list_poc_validations,
    validate_poc,
)


def test_poc_storage_keeps_immutable_revisions_and_validation_provenance() -> None:
    record = create_poc(
        title="Diagnostic source check",
        purpose="Verify a narrow response condition without changing target state.",
        origin="user_authored",
        language="python",
        source_code="def check(response):\n    return response.status_code == 200\n",
        author="test-operator",
        cve_ids=["cve-2026-1234"],
        cwe_ids=["cwe-79"],
    )
    assert record.current_revision == 1
    assert get_poc(record.poc_id) == record

    second = add_poc_revision(
        record.poc_id,
        "def check(response):\n    return response.status_code in {200, 204}\n",
        author="test-operator",
        rationale="Accept the documented no-content response.",
    )
    assert second.revision_number == 2
    assert second.parent_revision_number == 1

    revisions = list_poc_revisions(record.poc_id)
    assert [item.revision_number for item in revisions] == [2, 1]
    assert revisions[0].source_sha256 != revisions[1].source_sha256

    validation = validate_poc(record.poc_id, revision_number=1)
    assert validation.revision_number == 1
    assert validation.source_sha256 == revisions[1].source_sha256
    assert list_poc_validations(record.poc_id)[0].validation_id == validation.validation_id
    assert get_poc(record.poc_id).current_revision == 2
