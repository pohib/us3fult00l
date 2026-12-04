---
kb_id: aptt.tools.owasp-zap.automation-api
title: OWASP ZAP Automation Framework and API
category: Tools/OWASP-ZAP
tags: [owasp-zap, automation-framework, api, yaml, ci-cd, dast]
status: draft
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: null
review_interval_days: 180
sources:
  - title: ZAP Automation Framework
    publisher: ZAP Project
    url: https://www.zaproxy.org/docs/automate/automation-framework/
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
  - title: ZAP Automation Framework desktop add-on
    publisher: ZAP Project
    url: https://www.zaproxy.org/docs/desktop/addons/automation-framework/
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
  - title: ZAP API reference
    publisher: ZAP Project
    url: https://www.zaproxy.org/docs/api/
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
---

# OWASP ZAP Automation Framework and API

## Automation Framework

The ZAP Automation Framework is the preferred flexible mechanism for most non-trivial automated workflows. It uses a YAML plan describing the environment and ordered jobs. It is not tied to a particular container runtime.

A plan commonly defines:
- target environment and Context;
- authentication and users;
- spider/client-side spider jobs;
- passive scan completion/wait conditions;
- active scan configuration and policy;
- report generation and exit status.

Job order matters. For example, waiting for passive scanning before crawling/importing traffic is ineffective, and configuring an alert filter after alerts have already been produced does not retroactively change them.

Generate a template using the installed ZAP version's documented `-autogen*` options, edit it, validate it with the documented plan-check command, and then run it. Do not hand-author an assumed schema from an old example; job fields and add-on support evolve.

## Command-line execution

The Automation Framework documents `-autorun <source>` and recommends command-line/headless operation for automation when appropriate. The `-cmd` option can run a plan without displaying the desktop. Exit status may distinguish success, errors, and warnings; check the current version and any configured exitStatus job before interpreting CI results.

A successful process exit does not prove complete coverage. Preserve plan, ZAP version, add-on versions, logs, alerts, and coverage metadata.

## API

ZAP exposes a programmatic API in JSON, HTML, and XML forms. It can control many desktop features, including spidering, active scans, alert retrieval, and report generation. Use the current API catalogue and version-specific parameters.

Security baseline:
- retain the default loopback-only API exposure unless remote control is required;
- configure a strong API key;
- restrict allowed source addresses;
- do not expose the API to the public internet;
- protect API credentials and session files;
- disable file transfer endpoints unless required;
- use TLS or a protected local channel for remote access.

## APTT orchestration boundary

APTT currently supports ZAP XML result import only. It does not start ZAP, call its API, generate Automation Framework plans, or execute scans. An APTT adapter would need explicit target/Context binding, API-key handling, scan policy controls, job progress/cancellation, rate and duration limits, output parsing, and per-target policy enforcement before execution.
