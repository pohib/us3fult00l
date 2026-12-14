---
kb_id: aptt.tools.burp-suite.sequencer
title: Burp Sequencer and WebSockets
category: Tools/Burp-Suite
tags: [burp-suite, web, http, api]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: Burp Suite documentation
    publisher: PortSwigger
    url: https://portswigger.net/burp/documentation/contents
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: Burp Proxy
    publisher: PortSwigger
    url: https://portswigger.net/burp/documentation/desktop/tools/proxy
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: Burp Target Scope
    publisher: PortSwigger
    url: https://portswigger.net/burp/documentation/desktop/tools/target/scope
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Burp Sequencer and WebSockets

Sequencer evaluates the statistical quality of token samples such as session identifiers, anti-CSRF tokens, and password-reset tokens. Capture tokens from the correct response location and sufficient independent sessions; understand sample size and test assumptions before drawing conclusions. A weak statistical result is evidence about the tested sample, not proof of account takeover. WebSocket history and message tools expose bidirectional frames; preserve handshake, origin, cookies, subprotocol, direction, timing, and message order. Test authorization and message-level validation with dedicated accounts and bounded requests.
