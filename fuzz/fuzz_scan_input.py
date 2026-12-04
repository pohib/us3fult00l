"""Atheris coverage-guided fuzz target for untrusted APTT input parsers."""

from __future__ import annotations

import sys

import atheris

with atheris.instrument_imports():
    from vre.correlation.cpe import parse_cpe23
    from vre.core.exceptions import ScanParseError
    from vre.core.models import ScanInput
    from vre.input.parser import parse_scan


MAX_FUZZ_INPUT = 65_536


def test_one_input(data: bytes) -> None:
    if len(data) > MAX_FUZZ_INPUT:
        return

    text = data.decode("utf-8", errors="replace")
    try:
        parse_scan(ScanInput(raw_text=text))
    except ScanParseError:
        pass

    parse_cpe23(text)


if __name__ == "__main__":
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()
