from hypothesis import given, settings
from hypothesis import strategies as st

from vre.core.exceptions import ScanParseError
from vre.core.models import ScanInput
from vre.core.tasks import TaskAction, TaskStatus, transition_task
from vre.correlation.cpe import parse_cpe23
from vre.input.parser import parse_scan
from vre.tools.nmap import NmapAdapter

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
    st.booleans(),
)
def test_task_state_machine_is_total_for_arbitrary_transition_requests(
    status: TaskStatus,
    action: TaskAction,
    attempt: int,
    approval_required: bool,
) -> None:
    try:
        result = transition_task(
            status,
            action,
            attempt=attempt,
            approval_required=approval_required,
        )
    except ValueError:
        return

    assert result.previous is status
    assert isinstance(result.current, TaskStatus)
    expected_attempt = attempt + int(
        status is TaskStatus.QUEUED and action is TaskAction.DISPATCH
    )
    assert result.attempt == expected_attempt



@settings(max_examples=150, deadline=200)
@given(st.lists(st.integers(min_value=1, max_value=65535), min_size=1, max_size=100, unique=True))
def test_nmap_service_detection_port_serialization_is_exact(ports: list[int]) -> None:
    command = NmapAdapter().build_service_detection_command(
        target="192.0.2.10",
        ports=ports,
    )
    serialized = command.args[5]
    assert serialized == ",".join(str(port) for port in sorted(ports))
    assert tuple(int(item) for item in serialized.split(",")) == tuple(sorted(ports))


@settings(max_examples=150, deadline=200)
@given(st.lists(st.integers(min_value=-100000, max_value=100000), min_size=1, max_size=110))
def test_nmap_service_detection_rejects_out_of_range_or_oversized_port_lists(
    ports: list[int],
) -> None:
    valid = len(ports) <= 100 and all(1 <= port <= 65535 for port in ports)
    if len(set(ports)) != len(ports):
        valid = False
    if valid:
        command = NmapAdapter().build_service_detection_command(
            target="192.0.2.10",
            ports=ports,
        )
        assert command.args[5]
    else:
        try:
            NmapAdapter().build_service_detection_command(
                target="192.0.2.10",
                ports=ports,
            )
        except ValueError:
            return
        raise AssertionError("Invalid service-detection port lists must be rejected.")
