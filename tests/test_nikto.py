from vre.core.models import ScanInput
from vre.input.parser import parse_scan


def test_parse_nikto_text_and_auto_detect() -> None:
    raw = """- Nikto v2.5.0
+ Target IP:          192.0.2.44
+ Server: nginx
+ /admin/: Directory indexing found.
+ /test.php: Possible source disclosure.
"""
    result = parse_scan(ScanInput(raw_text=raw))
    assert result.parser == "nikto_text"
    assert len(result.findings) == 2
    assert result.findings[0].host == "192.0.2.44"
