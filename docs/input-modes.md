# Input modes

APTT accepts the original scanner output. The caller does not need to convert terminal output into a APTT-specific schema.

## Files

```powershell
aptt analyze .\scan.txt
aptt analyze .\scan.json --json
aptt analyze .\scan.xml --format nmap_xml --output .\report.json
```

The parser auto-detects supported formats from the content. The extension is not used as the format signal, so a text export can have any filename and JSON exports are parsed by their structure.

## Standard input

```powershell
nmap -sV -oN - 192.0.2.10 | aptt analyze
Get-Content .\scan.txt -Raw | aptt analyze -
```

## Manual multiline paste

```powershell
aptt analyze --paste
```

Paste the complete scanner output, then enter `.end` on a separate line. APTT analyzes everything pasted before that marker. Use `--format nmap`, `--format nuclei_jsonl`, or another supported format to override auto-detection.

## API / chatbot

Send the unmodified text to `POST /v1/analyze`:

```json
{
  "raw_text": "Starting Nmap 7.99\nNmap scan report for 192.0.2.10\n22/tcp open ssh OpenSSH 9.9p1",
  "format": "auto"
}
```

The response contains normalized hosts, services, findings, evidence and vulnerability candidates. Nmap TLS/HTTP NSE output and unknown-service fingerprints are preserved as findings; certificate subjects and selected fields are extracted separately. Reports also carry the optional `source_name` and a `source_sha256` digest of the decoded input before parser normalization. This records provenance metadata; it is not a retained copy of the raw source artifact. The request may set `enrich: false` to skip online CVE/PoC lookups or `store: false` to avoid saving the report; an unstored response has `report_id: null`. Product identity hints derived from certificates or response banners are explicitly low confidence and produce research leads, not confirmed version matches.

## Input behavior

- UTF-8 BOM and common ANSI terminal color sequences are stripped before format detection.
- Empty input and invalid structured files return a clear parse error.
- CLI input is read with a 2,000,000-character bound before parsing; the API request model enforces the same raw-text limit.
- Unknown JSON is not silently treated as a successful empty scan; the report contains a warning if it has no recognized services or findings.
- Filtered and closed Nmap ports remain visible, but APTT does not query CVEs for ports that are not confirmed open.
- Parsing and local report storage remain available when external vulnerability sources are offline. Source failures are reported separately.