from hypothesis import given, settings
from hypothesis import strategies as st

from vre.core.exceptions import ScanParseError
from vre.core.models import ScanInput
from vre.core.tasks import TaskAction, TaskStatus, transition_task
from vre.correlation.cpe import parse_cpe23
from vre.input.parser import parse_scan

SAFE_TEXT = st.text(
    alphabet=st.characters(blacklist_categories=("Cs",)),
    max_size=2048,
)


@settings(max_examples=150, deadline=500)
@given(SAFE_TEXT)
def test_scan_parser_handles_arbitrary_text_without_unexpected_exceptions(raw: str) -> None:
    try:
        result = parse_scan(ScanInput(raw_text=raw))
    except ScanParseError:
        return

    assert result.parser
    assert len(result.services) <= 2048
    assert len(result.findings) <= 2048


@settings(max_examples=300, deadline=200)
@given(SAFE_TEXT)
def test_cpe_parser_is_total_and_deterministic(value: str) -> None:
    first = parse_cpe23(value)
    second = parse_cpe23(value)

    assert first == second
    assert first is None or len(first) == 11


@settings(max_examples=100, deadline=200)
@given(
    st.sampled_from(["a", "o", "h"]),
    st.text(
        alphabet=st.characters(whitelist_categories=("Ll", "Nd")),
        min_size=1,
        max_size=20,
    ),
    st.text(alphabet=st.characters(whitelist_categories=("Ll", "Nd")), min_size=1, max_size=20),
    st.text(
        alphabet=st.characters(whitelist_categories=("Nd",)),
        min_size=1,
        max_size=12,
    ),
)
def test_legacy_cpe_conversion_always_produces_parseable_cpe(
    part: str, vendor: str, product: str, version: str
) -> None:
    from vre.correlation.cpe import to_cpe23

    converted = to_cpe23(f"cpe:/{part}:{vendor}:{product}:{version}")
    if converted is not None:
        assert parse_cpe23(converted) is not None



@settings(max_examples=200, deadline=200)
@given(
    st.sampled_from(list(TaskStatus)),
    st.sampled_from(list(TaskAction)),
    st.integers(min_value=0, max_value=5),
    st.integers(min_value=1, max_value=5),
    st.booleans(),
)
def test_task_state_machine_is_total_for_arbitrary_transition_requests(
    status: TaskStatus,
    action: TaskAction,
    attempt: int,
    max_attempts: int,
    approval_required: bool,
) -> None:
    try:
        result = transition_task(
            status,
            action,
            attempt=attempt,
            max_attempts=max_attempts,
            approval_required=approval_required,
        )
    except ValueError:
        return

    assert result.previous is status
    assert isinstance(result.current, TaskStatus)
    assert result.attempt <= max_attempts
