"""Tests for automatic scanner format detection and generic JSON input."""

from vre.core.models import ScanInput
from vre.input.parser import parse_scan


def test_auto_detects_pasted_nmap_normal_output() -> None:
    result = parse_scan(
        ScanInput(
            raw_text=(
                "Starting Nmap 7.99\n"
                "Nmap scan report for 192.0.2.10\n"
                "PORT STATE SERVICE VERSION\n"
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



def test_auto_detects_and_reimports_vre_json_report() -> None:
    result = parse_scan(
        ScanInput(
            raw_text=(
                '{"parser":"nmap_text","hosts":[{"address":"192.0.2.10","status":"up"}],'
                '"services":[{"fingerprint":{"host":"192.0.2.10","port":443,'
                '"product":"nginx","version":"1.26.0"}}],'
                '"findings":[{"source":"nmap_nse","title":"TLS evidence",'
                '"description":"certificate expired"}]}'
            )
        )
    )

    assert result.hosts[0].status == "up"
    assert result.services[0].product == "nginx"
    assert result.findings[0].description == "certificate expired"



def test_auto_detection_strips_utf8_bom_and_ansi_color_codes() -> None:
    result = parse_scan(
        ScanInput(
            raw_text=(
                "\ufeff\x1b[32mStarting Nmap 7.99\x1b[0m\n"
                "Nmap scan report for 192.0.2.10\n"
                "22/tcp open ssh OpenSSH 9.9p1"
            )
        )
    )

    assert result.services[0].product == "OpenSSH"



def test_parse_scan_preserves_source_name_and_original_input_hash() -> None:
    import hashlib

    from vre.core.models import ScanInput
    from vre.input.parser import parse_scan

    raw = (
        "\ufeffNmap scan report for 192.0.2.120\n"
        "PORT STATE SERVICE\n"
        "22/tcp open ssh\n"
    )
    result = parse_scan(
        ScanInput(raw_text=raw, format="auto", source_name="nmap-import.txt")
    )

    assert result.source_name == "nmap-import.txt"
    assert result.source_sha256 == hashlib.sha256(raw.encode("utf-8")).hexdigest()
