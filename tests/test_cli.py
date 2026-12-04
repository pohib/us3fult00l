import json
from pathlib import Path

from vre.core.models import ServiceResearch
from vre.main import _analyze


def _disable_external_research(monkeypatch, tmp_path: Path) -> None:
    from vre.config import settings

    monkeypatch.setattr(settings, "database_url", f"sqlite:///{tmp_path / 'history.db'}")
    monkeypatch.setattr("vre.main.research_cves", lambda identifiers: ([], [], []))
    monkeypatch.setattr(
        "vre.main.research_services",
        lambda services: ([ServiceResearch(fingerprint=item) for item in services], [], []),
    )


def test_cli_analyze_file_prints_service_summary(tmp_path: Path, capsys, monkeypatch) -> None:
    _disable_external_research(monkeypatch, tmp_path)
    scan_file = tmp_path / "scan.txt"
    scan_file.write_text(
        "Nmap scan report for 192.0.2.10\n"
        "PORT   STATE SERVICE VERSION\n"
        "22/tcp open ssh OpenSSH 9.3p1",
        encoding="utf-8",
    )

    exit_code = _analyze(str(scan_file), "auto", None, False)

    output = capsys.readouterr().out
    assert exit_code == 0
    assert "192.0.2.10:22/tcp" in output
    assert "OpenSSH 9.3p1" in output
    assert "Saved to APTT history as report #1" in output


def test_cli_analyze_writes_json_report(tmp_path: Path, monkeypatch) -> None:
    _disable_external_research(monkeypatch, tmp_path)
    scan_file = tmp_path / "scan.txt"
    report_file = tmp_path / "report.json"
    scan_file.write_text(
        "Nmap scan report for 192.0.2.10\n"
        "PORT   STATE SERVICE VERSION\n"
        "80/tcp open http Apache httpd 2.4.41",
        encoding="utf-8",
    )

    exit_code = _analyze(str(scan_file), "auto", str(report_file), False)

    report = json.loads(report_file.read_text(encoding="utf-8"))
    assert exit_code == 0
    assert report["services"][0]["fingerprint"]["product"] == "Apache httpd"


def test_cli_analyze_reports_invalid_file(capsys) -> None:
    exit_code = _analyze("missing-scan-file.txt", "auto", None, False)
    assert exit_code == 2
    assert "aptt:" in capsys.readouterr().err



def test_cli_history_compare_renders_summary(tmp_path, monkeypatch, capsys) -> None:
    from vre.config import settings
    from vre.core.models import ResearchReport, ServiceFingerprint, ServiceResearch
    from vre.main import run
    from vre.storage import save_report

    monkeypatch.setattr(settings, "database_url", f"sqlite:///{tmp_path / 'compare.db'}")
    first = ResearchReport(
        parser="nmap",
        services=[
            ServiceResearch(
                fingerprint=ServiceFingerprint(host="192.0.2.10", port=22, version="9.3")
            )
        ],
    )
    second = ResearchReport(
        parser="nmap",
        services=[
            ServiceResearch(
                fingerprint=ServiceFingerprint(host="192.0.2.10", port=22, version="9.9")
            )
        ],
    )
    first_id = save_report(first)
    second_id = save_report(second)

    try:
        run(["history", "compare", str(first_id), str(second_id)])
    except SystemExit as exc:
        assert exc.code is None

    output = capsys.readouterr().out
    assert "Services: +0 -0 ~1 =0" in output



def test_cli_interactive_paste_reads_until_end_marker(
    tmp_path: Path, capsys, monkeypatch
) -> None:
    import io
    import sys

    _disable_external_research(monkeypatch, tmp_path)
    pasted = (
        "Starting Nmap 7.99\n"
        "Nmap scan report for 192.0.2.77\n"
        "PORT STATE SERVICE VERSION\n"
        "22/tcp open ssh OpenSSH 9.9p1\n"
        ".end\n"
    )
    monkeypatch.setattr(sys, "stdin", io.StringIO(pasted))

    exit_code = _analyze("-", "auto", None, False, paste=True)

    output = capsys.readouterr().out
    assert exit_code == 0
    assert "192.0.2.77:22/tcp" in output
    assert "OpenSSH 9.9p1" in output



def test_cli_analyze_accepts_json_file_with_auto_detection(
    tmp_path: Path, monkeypatch
) -> None:
    _disable_external_research(monkeypatch, tmp_path)
    scan_file = tmp_path / "scan.json"
    scan_file.write_text(
        '{"services":[{"host":"192.0.2.10","port":443,'
        '"protocol":"tcp","product":"nginx","version":"1.26.0"}]}',
        encoding="utf-8",
    )

    exit_code = _analyze(str(scan_file), "auto", None, True)

    assert exit_code == 0



def test_cli_serve_rejects_non_loopback_bind_before_starting_server(monkeypatch) -> None:
    import pytest

    from vre.main import run

    def unexpected_server_start(*args, **kwargs):
        raise AssertionError("uvicorn must not start on a non-loopback interface")

    monkeypatch.setattr("vre.main.uvicorn.run", unexpected_server_start)
    with pytest.raises(SystemExit) as exc_info:
        run(["serve", "--host", "0.0.0.0"])
    assert exc_info.value.code == 2


def test_default_api_start_rejects_non_loopback_settings(monkeypatch) -> None:
    import pytest

    from vre.config import settings
    from vre.main import run

    monkeypatch.setattr(settings, "host", "192.0.2.10")

    def unexpected_server_start(*args, **kwargs):
        raise AssertionError("uvicorn must not start on a non-loopback interface")

    monkeypatch.setattr("vre.main.uvicorn.run", unexpected_server_start)
    with pytest.raises(SystemExit) as exc_info:
        run([])
    assert exc_info.value.code == 2


def test_loopback_host_validation_accepts_ipv4_ipv6_and_localhost() -> None:
    from vre.main import _is_loopback_host

    assert _is_loopback_host("127.0.0.1")
    assert _is_loopback_host("::1")
    assert _is_loopback_host("[::1]")
    assert _is_loopback_host("localhost")
    assert not _is_loopback_host("0.0.0.0")
    assert not _is_loopback_host("192.0.2.10")



def test_cli_analyze_reports_unwritable_output_path(tmp_path: Path, capsys, monkeypatch) -> None:
    _disable_external_research(monkeypatch, tmp_path)
    scan_file = tmp_path / "scan.txt"
    scan_file.write_text(
        "Nmap scan report for 192.0.2.10\n"
        "PORT STATE SERVICE VERSION\n"
        "22/tcp open ssh OpenSSH 9.3p1",
        encoding="utf-8",
    )
    output_path = tmp_path / "missing-directory" / "report.json"

    exit_code = _analyze(str(scan_file), "auto", str(output_path), False)

    assert exit_code == 2
    assert "could not write report" in capsys.readouterr().err
