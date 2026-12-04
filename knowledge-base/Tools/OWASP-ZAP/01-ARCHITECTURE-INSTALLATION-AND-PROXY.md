---
kb_id: aptt.tools.owasp-zap.architecture-proxy
title: OWASP ZAP architecture, installation, and proxy setup
category: Tools/OWASP-ZAP
tags: [owasp-zap, zap, proxy, installation, browser, https]
status: draft
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: null
review_interval_days: 180
sources:
  - title: ZAP getting started
    publisher: ZAP Project
    url: https://www.zaproxy.org/docs/desktop/start/
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
  - title: ZAP desktop user guide
    publisher: ZAP Project
    url: https://www.zaproxy.org/docs/desktop/
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
  - title: ZAP releases
    publisher: ZAP Project
    url: https://www.zaproxy.org/download/
    source_type: primary-release
    accessed: 2026-12-04
    reliability: high
---

# OWASP ZAP architecture, installation, and proxy setup

## Operating model

ZAP is an intercepting HTTP(S) proxy. A browser or test client sends application traffic through ZAP; ZAP records requests and responses, builds a Sites tree, and runs passive rules against observed messages. The operator can inspect and modify requests, set breakpoints, explore the application manually, or initiate crawler/scanner workflows.

ZAP is not a network-wide transparent monitor by default. The client must be configured to use the proxy, or be launched through a ZAP workflow that configures the browser.

## Installation and add-ons

Use the official ZAP download and installation instructions for the target operating system. Record the exact ZAP version, Java/runtime requirements if applicable, installed add-ons, and update channel. ZAP's add-on marketplace can change available scanner rules and UI features independently of the base application; include relevant add-on versions in reproducibility records.

Do not install unofficial builds or copy add-on JARs from untrusted sources. For repeatable CI, pin the ZAP image/release and add-on set rather than silently tracking an unreviewed latest build.

## Configure the browser proxy

1. Start ZAP and identify its configured local proxy address and port.
2. Launch a browser through ZAP's Manual Explore workflow or configure a dedicated browser profile to use that proxy.
3. Browse only the application and paths included in the active assessment.
4. Confirm requests appear in the History and Sites views.
5. For HTTPS inspection, use the ZAP-generated root CA only in the dedicated test browser/profile and only for the assessment environment. Remove the trust after testing.
6. Do not install the ZAP root certificate into a general-purpose or enterprise-wide trust store.

If the application does not appear in ZAP, check the browser proxy configuration, ZAP listener address, local firewall, DNS, and whether the application is reachable outside the proxy. Do not disable TLS validation globally to work around a proxy issue.

## Main UI concepts

The desktop UI is organized around a Sites tree, request/response workspace, and information panels such as History, Alerts, Spider, and Active Scan. Tabs may be hidden until a feature is used. Record the relevant tab, request, alert, and session when capturing evidence.

## Proxy and API exposure

Keep the proxy and API bound to loopback unless a specific network topology requires otherwise. ZAP's API is local-only by default; if remote API access is enabled, restrict source addresses, require the API key, use protected transport, and do not expose it to untrusted networks. Never place the API key in screenshots, shell history, or public logs.
