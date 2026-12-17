# Input modes

APTT accepts the original scanner output. The caller does not need to convert terminal output into an APTT-specific schema.

## Files

With the Docker Compose installer, the CLI runs inside a container. Copy host
files into the installation's input directory, then refer to them through the
mounted /input path. Write generated files under /app/data so they persist on
the host under the app's data directory.

~~~powershell
Copy-Item .\scan.txt "$env:LOCALAPPDATA\APTT\app\input\scan.txt"
aptt analyze /input/scan.txt

Copy-Item .\scan.xml "$env:LOCALAPPDATA\APTT\app\input\scan.xml"
aptt analyze /input/scan.xml --format nmap_xml --output /app/data/report.json
~~~

The resulting report file is available on the host at
%LOCALAPPDATA%\APTT\app\data\report.json. The parser auto-detects supported
formats from the content. The extension is not used as the format signal, so
a text export can have any filename and JSON exports are parsed by their
structure. When running the Python CLI directly outside Compose, ordinary host
filesystem paths may be used.

## Standard input

Piping from a host process does not require a mounted input file:

~~~powershell
nmap -sV -oN - 192.0.2.10 | aptt analyze
Get-Content .\scan.txt -Raw | aptt analyze -
~~~

## Manual multiline paste

~~~powershell
aptt analyze --paste
~~~

Paste the complete scanner output, then enter .end on a separate line. APTT
analyzes everything pasted before that marker. Use --format nmap,
--format nuclei_jsonl, or another supported format to override auto-detection.

## API / chatbot

The Compose API is already started by the installer and is available at
http://127.0.0.1:8765. Requests through the Docker-published port must include
the bearer token from the installation's .env file:

~~~bash
APTT_API_TOKEN="$(sed -n 's/^APTT_API_TOKEN=//p' "$APP_DIR/.env" | head -n1)"
curl -fsS -H "Authorization: Bearer $APTT_API_TOKEN" \
  http://127.0.0.1:8765/v1/analyze \
  -H "Content-Type: application/json" \
  -d '{"raw_text":"Starting Nmap 7.99","format":"auto"}'
~~~

The request body can include raw_text, format, engagement_id, enrich, and
store. The response contains normalized hosts, services, findings, evidence
and vulnerability candidates. Nmap TLS/HTTP NSE output and unknown-service
fingerprints are preserved as findings; certificate subjects and selected
fields are extracted separately. Reports also carry optional source_name and
a source_sha256 digest of the decoded input before parser normalization. This
records provenance metadata; it is not a retained copy of the raw source
artifact. An unstored response has report_id: null. Product identity hints
derived from certificates or response banners are explicitly low confidence
and produce research leads, not confirmed version matches.

## Input behavior

- UTF-8 BOM and common ANSI terminal color sequences are stripped before format detection.
- Empty input and invalid structured files return a clear parse error.
- CLI input is read with a 2,000,000-character bound before parsing; the API request model enforces the same raw-text limit.
- Unknown JSON is not silently treated as a successful empty scan; the report contains a warning if it has no recognized services or findings.
- Filtered and closed Nmap ports remain visible, but APTT does not query CVEs for ports that are not confirmed open.
- Parsing and local report storage remain available when external vulnerability sources are offline. Source failures are reported separately.


## Read-only conversational assessment mode

The file, stdin, paste and API input paths above support deterministic ingestion of supplied scanner output. They are not yet a complete interactive read-only assessment mode. APTT currently does not orchestrate the iterative loop of collecting stage/target/Scope/stealth settings, suggesting the next command, accepting the operator-run command's stdout/stderr or output file, recording observations and Evidence, and proposing the next step. The optional Open WebUI integration can explain a submitted scan and suggest a check, but it does not provide that persistent stage-aware loop or execute tools. This gap is tracked in [current-state-audit.md](current-state-audit.md).
