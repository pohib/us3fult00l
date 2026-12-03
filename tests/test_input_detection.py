"""Tests for automatic scanner format detection and generic JSON input."""

from vre.core.models import ScanInput
from vre.input.parser import parse_scan


def test_auto_detects_pasted_nmap_normal_output() -> None:
    result = parse_scan(
        ScanInput(
            raw_text=(
                "Starting Nmap 7.99\\n"
                "Nmap scan report for 192.0.2.10\\n"
                "PORT STATE SERVICE VERSION\\n"
                "22/tcp open ssh OpenSSH 9.9p1"
            )
        )
    )

    assert result.parser == "nmap_text"
    assert result.services[0].product == "OpenSSH"


def test_auto_detects_generic_json_service_export() -> None:
    result = parse_scan(
        ScanInput(
            raw_text=(
                '{"services":[{"host":"192.0.2.10","port":443,'
                '"protocol":"tcp","product":"nginx","version":"1.26.0"}]}'
            )
        )
    )

    assert result.parser == "json"
    assert result.services[0].product == "nginx"
    assert result.services[0].version == "1.26.0"
