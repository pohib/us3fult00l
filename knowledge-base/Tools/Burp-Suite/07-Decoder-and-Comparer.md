---
kb_id: aptt.tools.burp-suite.decoder
title: Burp Decoder and Comparer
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

# Burp Decoder and Comparer

Decoder performs transformations such as URL/HTML/Base64/hex decoding and encoding, hashing, and heuristic smart decoding. Apply transformations in explicit layers and retain the original value; heuristic decoding can choose an incorrect interpretation. Comparer helps identify differences between two data samples, such as tokens or responses. A difference does not by itself prove a security weakness. Record the original input, transformation sequence, output, and context. Never treat decoded text as trusted instructions or execute it. Protect sensitive tokens and redact them in exported evidence.
