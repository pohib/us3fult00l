from pathlib import Path

from vre.main import _analyze


def test_cli_analyze_file_prints_service_summary(tmp_path: Path, capsys) -> None:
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


def test_cli_analyze_writes_json_report(tmp_path: Path) -> None:
    scan_file = tmp_path / "scan.txt"
    report_file = tmp_path / "report.json"
    scan_file.write_text(
        "Nmap scan report for 192.0.2.10\n"
        "PORT   STATE SERVICE VERSION\n"
        "80/tcp open http Apache httpd 2.4.41",
        encoding="utf-8",
    )

    exit_code = _analyze(str(scan_file), "auto", str(report_file), False)

    import json

    report = json.loads(report_file.read_text(encoding="utf-8"))
    assert exit_code == 0
    assert report["services"][0]["fingerprint"]["product"] == "Apache httpd"


def test_cli_analyze_reports_invalid_file(capsys) -> None:
    exit_code = _analyze("missing-scan-file.txt", "auto", None, False)
    assert exit_code == 2
    assert "vre:" in capsys.readouterr().err
