# Full functional smoke test on Kali Linux

This runbook verifies the features currently implemented in APTT. It is a functional smoke test, not a substitute for the full PostgreSQL-backed regression suite and CI fuzzing.

Use only the local test target `127.0.0.1` for the execution test below. The Compose Worker runs in its own network namespace, so this address refers to the Worker container itself, not the Kali host.

## 1. Update and verify the installation

Find the installed application directory and use the dedicated updater. It
updates the checkout, refreshes the launcher, rebuilds images, and applies
migrations while preserving .env and the PostgreSQL volume:

```bash
APP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/aptt/app"
bash "$APP_DIR/scripts/update.sh"
FIXTURE="/app/tests/fixtures/nmap_full_normal.txt"
```

Do not use the fresh-install script to update an existing installation.

If the installation directory is not present yet, use the one-line installer:

```bash
curl -fsSL https://raw.githubusercontent.com/pohib/us3fult00l/main/scripts/install.sh | bash
```

Verify that help does not start application services and that normal commands do not print Compose container summaries:

```bash
aptt
aptt --help
aptt tools list
```

Expected:
- the first two commands display CLI help;
- `aptt tools list` displays the tool capability catalog;
- no `[+] Running`, `Container ... Healthy`, or migration-container status block appears before CLI output.

The launcher quietly ensures PostgreSQL, API, and Worker are running. It does not rebuild images or rerun migrations for every command. Use `scripts/update.sh` after application updates; `scripts/install.sh` is reserved for a fresh installation.

## 2. Verify the local runtime and API

The API requires the bearer token generated in the installation's `.env`.
Load it without printing it to the terminal, then use a small helper for
authenticated requests:

```bash
APTT_API_TOKEN="$(sed -n 's/^APTT_API_TOKEN=//p' "$APP_DIR/.env" | head -n1)"
test -n "$APTT_API_TOKEN" || { echo "APTT_API_TOKEN is missing" >&2; exit 1; }
api() {
  curl -fsS -H "Authorization: Bearer $APTT_API_TOKEN" "$@"
}

api http://127.0.0.1:8765/health
api http://127.0.0.1:8765/v1/tools/capabilities | python -m json.tool
api http://127.0.0.1:8765/v1/projects | python -m json.tool
```

A direct unauthenticated request may return HTTP 403; this is expected when
the API token is not supplied. The health endpoint should return a healthy
response when called with the token. The capability endpoint should return
the declared tool catalog; catalog presence does not mean a tool is executable.

For direct infrastructure diagnostics, use Compose explicitly:

```bash
dc() {
  docker compose --env-file "$APP_DIR/.env" \
    -f "$APP_DIR/compose.yaml" --project-directory "$APP_DIR" "$@"
}

dc ps
dc logs --tail=100 postgres migrate api worker
```

Expected services: PostgreSQL healthy, API running, Worker running, and the one-shot migration service completed successfully.

## 3. Check tool catalog filters

```bash
aptt tools list
aptt tools list --domain network
aptt tools list --domain web --action active_scan --json
aptt tools list --platform kali --import-format nmap_xml --json
```

Check that results show each capability's integration maturity. Catalog-only and import-only entries must not be presented as executable adapters.

## 4. Test scanner parsing and report history

The repository includes a sanitized Nmap fixture:

```bash
aptt analyze "$FIXTURE" --no-enrich --json --no-store
```

This checks input reading, format detection, Nmap normal-text parsing, normalized JSON output, and the no-store option.

Run one optional online-enrichment pass (NVD, CISA KEV, and available PoC metadata sources). It needs outbound internet access and may be slower or return source warnings when a provider is rate-limited:

```bash
aptt analyze "$FIXTURE" --json --no-store
```

Run it again without `--no-store` to test PostgreSQL report persistence:

```bash
aptt analyze "$FIXTURE" --no-enrich
aptt history list
```

Copy a report ID from the history output and inspect it:

```bash
aptt history show <REPORT_ID>
aptt history show <REPORT_ID> --json
```

Create a second saved report from the fixture, copy both IDs from history, and
test the comparison command:

```bash
aptt analyze "$FIXTURE" --no-enrich
aptt history compare <BEFORE_REPORT_ID> <AFTER_REPORT_ID> --json
```

Test the stdin and paste input modes:

```bash
cat "$APP_DIR/tests/fixtures/nmap_full_normal.txt" | aptt analyze --no-enrich --json --no-store
aptt analyze --paste --no-enrich --no-store
```

For paste mode, enter a few lines of sample scanner output and finish with `.end` on its own line.

### Test other supported scanner formats

Use real exports from the corresponding scanners, or sanitized fixtures. For this Compose installation, copy a host file into the mounted input directory (for example, cp ./scan.xml "$APP_DIR/input/scan.xml") and pass its container path (/input/scan.xml). Run each file through the same command shape, substituting the appropriate format:

```bash
aptt analyze /input/FILE --format nmap_xml --no-enrich --json --no-store
aptt analyze /input/FILE --format nmap_grepable --no-enrich --json --no-store
aptt analyze /input/FILE --format nuclei_json --no-enrich --json --no-store
aptt analyze /input/FILE --format nuclei_jsonl --no-enrich --json --no-store
aptt analyze /input/FILE --format nuclei_text --no-enrich --json --no-store
aptt analyze /input/FILE --format sarif --no-enrich --json --no-store
aptt analyze /input/FILE --format nessus_xml --no-enrich --json --no-store
aptt analyze /input/FILE --format zap_xml --no-enrich --json --no-store
aptt analyze /input/FILE --format trivy_json --no-enrich --json --no-store
aptt analyze /input/FILE --format sqlmap_text --no-enrich --json --no-store
aptt analyze /input/FILE --format whatweb_json --no-enrich --json --no-store
aptt analyze /input/FILE --format masscan_json --no-enrich --json --no-store
aptt analyze /input/FILE --format openvas_xml --no-enrich --json --no-store
aptt analyze /input/FILE --format nikto_text --no-enrich --json --no-store
aptt analyze /input/FILE --format burp_xml --no-enrich --json --no-store
aptt analyze /input/FILE --format grype_json --no-enrich --json --no-store
aptt analyze /input/FILE --format osv_scanner_json --no-enrich --json --no-store
```

Supported input types and their expected exports are documented in [scanner-formats.md](scanner-formats.md). A parser should either produce a structured report or a clear unsupported/invalid-input error; it must not silently reinterpret unrelated input as Nmap.

## 5. Test Projects, Engagements, and report isolation

Create a project:

```bash
aptt projects create --name "Kali APTT smoke test" --description "Local functional verification"
aptt projects list
```

Copy the returned Project ID:

```bash
PROJECT_ID="<PROJECT_ID>"
aptt projects show "$PROJECT_ID"
```

Create an Unscoped Engagement for the local Worker smoke test:

```bash
aptt engagements create \
  --project-id "$PROJECT_ID" \
  --name "Local Nmap worker test" \
  --objective "Verify the bounded Nmap Worker path against its own container loopback" \
  --profile gray_box \
  --mode automated \
  --scope-mode unscoped \
  --impact-profile active
```

Copy its ID and inspect it:

```bash
ENGAGEMENT_ID="<ENGAGEMENT_ID>"
aptt engagements list --project-id "$PROJECT_ID"
aptt engagements show "$ENGAGEMENT_ID"
```

Attach the Nmap fixture report to this Engagement and inspect the engagement-specific history:

```bash
aptt analyze "$FIXTURE" \
  --no-enrich --engagement-id "$ENGAGEMENT_ID"
aptt history list --engagement-id "$ENGAGEMENT_ID"
aptt recommendations list --engagement-id "$ENGAGEMENT_ID"
```

If recommendations are present, copy one recommendation ID and test a status update:

```bash
aptt recommendations set-status <RECOMMENDATION_ID> executed \
  --engagement-id "$ENGAGEMENT_ID"
aptt recommendations list --engagement-id "$ENGAGEMENT_ID"
```

The fixture may produce no recommendations for a particular input; in that case, the status-update test is not applicable.

## 6. Test Scope modes and decision history

Create a second Engagement in the default Scoped mode, without adding a policy:

```bash
aptt engagements create \
  --project-id "$PROJECT_ID" \
  --name "Scoped policy boundary test" \
  --mode automated \
  --scope-mode scoped \
  --impact-profile active
```

Copy its ID:

```bash
SCOPED_ENGAGEMENT_ID="<SCOPED_ENGAGEMENT_ID>"
aptt engagements show "$SCOPED_ENGAGEMENT_ID"
```

A Scoped Engagement without a configured Scope policy must not silently become Unscoped. Verify that a decision is rejected before adding a policy:

```bash
if aptt scope evaluate \
  --engagement-id "$SCOPED_ENGAGEMENT_ID" \
  --target 127.0.0.1 \
  --action active_scanning \
  --protocol tcp; then
  echo "ERROR: a Scoped Engagement without a policy was unexpectedly allowed" >&2
  exit 1
else
  echo "Scoped-without-policy denial: OK"
fi
```

Create a technical target/action/time policy. No legal authorization reference or confirmation is requested:

```bash
NOW="$(date --iso-8601=seconds)"
UNTIL="$(date -d '+2 hours' --iso-8601=seconds)"
cat > "$APP_DIR/input/scope-policy.json" <<EOF
{
  "inclusions": [{"kind": "ip", "value": "127.0.0.1"}],
  "exclusions": [{"kind": "ip", "value": "127.0.0.2"}],
  "permitted_actions": ["active_scanning"],
  "valid_from": "$NOW",
  "valid_until": "$UNTIL"
}
EOF

aptt scope set \
  --engagement-id "$SCOPED_ENGAGEMENT_ID" \
  --policy-json /input/scope-policy.json \
  --created-by kali-smoke-test \
  --reason "Test technical target/action/time policy"

aptt scope show --engagement-id "$SCOPED_ENGAGEMENT_ID"
aptt scope history --engagement-id "$SCOPED_ENGAGEMENT_ID"
```

Evaluate an included target, an excluded target, and an action not present in the policy:

```bash
aptt scope evaluate --engagement-id "$SCOPED_ENGAGEMENT_ID" \
  --target 127.0.0.1 --action active_scanning --protocol tcp --third-party unknown

aptt scope evaluate --engagement-id "$SCOPED_ENGAGEMENT_ID" \
  --target 127.0.0.2 --action active_scanning --protocol tcp

aptt scope evaluate --engagement-id "$SCOPED_ENGAGEMENT_ID" \
  --target 127.0.0.1 --action exploit_execution

aptt scope decisions --engagement-id "$SCOPED_ENGAGEMENT_ID"
```

The first decision should be allowed because the target, action, and time window match; the excluded target and unpermitted action should be denied. Unknown third-party metadata does not act as a legal authorization gate. The Unscoped decision should state that no Scope target allowlist is applied. Neither mode establishes legal authorization; that remains the operator's responsibility.

## 7. Execute one bounded Nmap Worker task

The Compose Worker image includes Nmap. Create one idempotent task against the Worker container's own loopback:

```bash
TASK_KEY="kali-smoke-$(date +%s)"
aptt tasks create \
  --engagement-id "$ENGAGEMENT_ID" \
  --type network_discovery \
  --target 127.0.0.1 \
  --action active_scanning \
  --tool-id nmap \
  --idempotency-key "$TASK_KEY" \
  --created-by kali-smoke-test \
  --third-party no \
  --input-json '{"profile":"quick_tcp","enrich":false}'
```

Copy the returned Task ID:

```bash
TASK_ID="<TASK_ID>"
aptt tasks show "$TASK_ID"
aptt tasks list --engagement-id "$ENGAGEMENT_ID"
```

Check the corresponding API resources against the same PostgreSQL records:

```bash
api "http://127.0.0.1:8765/v1/engagements/$ENGAGEMENT_ID" | python -m json.tool
api "http://127.0.0.1:8765/v1/engagements/$ENGAGEMENT_ID/recommendations" | python -m json.tool
api "http://127.0.0.1:8765/v1/engagements/$ENGAGEMENT_ID/tasks" | python -m json.tool
api "http://127.0.0.1:8765/v1/tasks/$TASK_ID/events" | python -m json.tool
api "http://127.0.0.1:8765/v1/tasks/$TASK_ID/artifacts" | python -m json.tool
```

The Worker runs asynchronously. Repeat `aptt tasks show "$TASK_ID"` until the task reaches a terminal state (`completed`, `failed`, or `blocked`). A successful run should include an Nmap result and task artifacts.

Inspect lifecycle events and artifacts:

```bash
aptt tasks events "$TASK_ID"
aptt tasks artifacts "$TASK_ID"
```

If artifact metadata is returned, copy an artifact ID and download it:

```bash
aptt tasks artifacts "$TASK_ID" \
  --download <ARTIFACT_ID> \
  --output /app/data/aptt-worker-artifact.xml
```

Verify the downloaded artifact exists and is non-empty:

```bash
ls -lh "$APP_DIR/data/aptt-worker-artifact.xml"
```

Inspect Worker logs if the task fails:

```bash
dc logs --tail=200 worker
```

This smoke test verifies the quick TCP discovery path. Service-version detection runs only when the discovery pass finds open TCP ports that can be individually permitted by the active Scope policy. A scan of the Worker's loopback may find no open ports, so it does not guarantee that the optional service-detection pass is exercised.


### 7.1. Execute one low-impact HTTPX Worker task

The Compose Worker image includes the checksum-verified ProjectDiscovery HTTPX binary. Start a tiny local HTTP server inside the Worker container so the probe has a deterministic in-scope response:

```bash
docker compose --env-file .env exec -T worker sh -c \
  'python -m http.server 8766 --bind 127.0.0.1 >/tmp/aptt-smoke-http.log 2>&1 & echo $! >/tmp/aptt-smoke-http.pid'
```

Create one low-impact task against that loopback origin:

```bash
HTTPX_TASK_KEY="kali-httpx-smoke-$(date +%s)"
aptt tasks create \
  --engagement-id "$ENGAGEMENT_ID" \
  --type web_discovery \
  --target http://127.0.0.1:8766/ \
  --action low_impact_discovery \
  --tool-id httpx \
  --idempotency-key "$HTTPX_TASK_KEY" \
  --created-by kali-smoke-test \
  --third-party no
```

Copy the returned Task ID, then wait for `completed`. A successful response should produce one unverified URL asset observation and the raw JSONL plus normalized JSON artifacts. HTTPX does not follow redirects or retry the request. Stop the temporary server afterwards:

```bash
docker compose --env-file .env exec -T worker sh -c \
  'kill "$(cat /tmp/aptt-smoke-http.pid)" 2>/dev/null || true; rm -f /tmp/aptt-smoke-http.pid'
```

## 8. Verify PostgreSQL persistence and API consistency

Restart the application services (this does not delete the database volume):

```bash
dc restart api worker
api http://127.0.0.1:8765/health
aptt projects show "$PROJECT_ID"
aptt engagements show "$ENGAGEMENT_ID"
aptt history list --engagement-id "$ENGAGEMENT_ID"
aptt tasks show "$TASK_ID"
```

Records should remain available after the API and Worker restart. Do not run `docker compose down -v`; that removes the persistent PostgreSQL volume.

## 9. Review logs and final status

```bash
dc ps
dc logs --tail=100 postgres migrate api worker
```

Check for:
- PostgreSQL health-check failures;
- Alembic migration errors;
- API startup errors;
- Worker database/lease errors;
- Nmap executable or version-detection failures;
- task state inconsistencies or missing artifact hashes.

## 10. Optional cleanup

After all tests have completed, close both test Engagements and archive the
test Project if you do not need to keep the records:

```bash
aptt engagements set-status "$SCOPED_ENGAGEMENT_ID" closed
aptt engagements set-status "$ENGAGEMENT_ID" closed
aptt projects set-status "$PROJECT_ID" archived
```

## 11. Regression tests and fuzzing

The production runtime image intentionally does not include development dependencies. The complete pytest, PostgreSQL migration, container-build, Hypothesis, and Atheris suites run in GitHub Actions on pushes and pull requests. Check the latest run at [the repository Actions page](https://github.com/pohib/us3fult00l/actions).

Current fuzzing is an initial baseline, not complete coverage of every parser and state machine. See [fuzzing.md](fuzzing.md) for running the property suite and Atheris locally from a development checkout.

## 12. CLI Shell and TUI physical-terminal qualification

Run these checks in real supported terminals on both Kali Linux and Windows.
GitHub Actions tests parser logic and simulated terminal dimensions, but cannot
prove keyboard behavior, terminal rendering, or input compatibility on every
terminal emulator.

CLI Shell:

- Start `aptt shell`; verify the prompt uses one `>` and the active workspace
  context is visible.
- Exercise command completion, persistent history, Ctrl-C, Backspace, empty
  input, invalid command recovery, and `help`.
- Verify input remains readable while typing; valid command highlighting is
  light green, invalid command tokens/errors are red, and redirected output or
  `NO_COLOR=1` contains no ANSI escapes.
- Open a stage and operation through `use`; return with `use back`; configure
  a tool and inspect the effective argv preview.
- Open the Task Manager, select a Task without typing its identifier, and
  inspect attempts, events, results, errors, and artifacts.

Textual TUI:

- Start `aptt tui`; navigate all twelve lifecycle stages using keyboard only.
- Open Stage Hub operations, tool configuration, Task Manager, Evidence,
  Findings, PoC, and report views; verify that navigation returns to the
  expected workspace without losing active Engagement context.
- Resize to a narrow terminal (including 60x24 where supported); verify that
  sidebar and main content remain usable.
- Switch application language and verify that shortcuts and help labels remain
  localized and interactive.
- Import operator-collected stdout/stderr and confirm that the report and
  resulting Evidence are visible from the same Engagement.

Record OS, terminal emulator/version, terminal dimensions, tested workflows,
and any failure output. Do not mark Stage 1 terminal qualification complete
until both operating systems have been tested.

## What this test does not prove

- It does not qualify the GUI; GUI implementation and packaging are deferred until standalone APTT completion.
- It does not prove that every catalogued tool can execute. The Worker has five concrete bounded adapters: Nmap, Subfinder, HTTPX, dnsx, and Nuclei; the remaining catalog entries are not executable integrations.
- This runbook exercises the Nmap and HTTPX paths; it does not provide an end-to-end manual test of every supported Worker adapter, Nmap hostname/CIDR binding, HTTPX redirect/alias binding, or remote multi-user security. dnsx and Nuclei have dedicated automated execution and normalization coverage.
- It does not automatically test every scanner's parser without a representative export for that format.
- It does not establish legal authorization. You are responsible for ensuring that you have the legal right and permission to assess each system you select. APTT does not require an in-app authorization attestation.
