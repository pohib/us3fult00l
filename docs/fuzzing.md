# APTT fuzzing and robustness tests

Fuzzing supplements, but never replaces, ordinary unit, integration, and regression tests.

## Current coverage

- Hypothesis property tests exercise arbitrary text through the scan-format dispatcher and verify CPE parser determinism and conversion invariants.
- Atheris provides a coverage-guided target for the scan parser and CPE parser.
- The CI pull-request workflow runs the deterministic property suite and a bounded Atheris smoke campaign.
- A weekly scheduled workflow runs a longer campaign and uploads crash artifacts when present.

These targets are an initial baseline, not complete fuzz coverage of APTT. Additional targets are required for every parser, API boundary, state machine, database serialization path, and migration.

## Run property-based tests

Install development dependencies and run:

```bash
pip install -e ".[dev]"
pytest tests/test_fuzz_properties.py
```

Hypothesis records failing examples in its example database and prints reproduction details when a property fails. Keep regression tests for every confirmed bug.

## Run coverage-guided fuzzing

Install the fuzz extra and run the seeded scan-parser target:

```bash
pip install -e ".[dev,fuzz]"
python fuzz/fuzz_scan_input.py fuzz/corpus/scan -runs=1000 -max_len=65536
```

For a longer local campaign:

```bash
python fuzz/fuzz_scan_input.py fuzz/corpus/scan -max_total_time=300 -max_len=65536
```

Atheris/libFuzzer crash inputs should be preserved as regression fixtures after triage. Reproduce a crash by passing its file path to the same target.

## Rules for new fuzz targets

1. Fuzz parsers and pure transformations offline; do not send fuzz payloads to live targets.
2. Bound input size, nesting, collection counts, runtime, and memory.
3. Treat expected validation failures as normal parser outcomes; unexpected exceptions, hangs, excessive resource use, and invariant violations are bugs.
4. Seed corpora only with sanitized, redistributable fixtures. Never commit credentials, secrets, customer data, or live target artifacts.
5. Keep a minimized crash input and a deterministic regression test for every confirmed issue.
6. Add property tests for invariants and metamorphic behavior, not merely "does not crash".
7. Add PostgreSQL-backed fuzz/property tests for transaction atomicity, uniqueness, concurrency, and engagement isolation when the PostgreSQL storage migration lands.

## Planned expansion

- XML parsers: Nmap, Nessus, OpenVAS, Burp, and ZAP; include malformed namespaces, deeply nested nodes, entity declarations, and oversized text.
- JSON/SARIF parsers: malformed roots, mixed types, missing fields, duplicate keys, and large arrays.
- Fingerprint and identity logic: escaped CPE components, unusual version strings, Unicode, delimiters, and ambiguous banners.
- API schemas: oversized payloads, invalid enums, deeply nested structures, malformed IDs, and cross-engagement references.
- Workflow state machines: random valid/invalid transition sequences and attempts to cross engagement boundaries.
- PostgreSQL layer: migrations, rollback, concurrent duplicate creation, serialization round trips, and recovery after interrupted transactions.
