---
kb_id: aptt.tools.burp-suite.installation
title: Burp Suite installation and configuration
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

# Burp Suite installation and configuration

Install Burp only from the official PortSwigger distribution and select the edition appropriate to the workflow. Review the current system requirements and update channel; record exact version, edition, OS, Java/runtime packaging, and project configuration. Use a dedicated Burp project per assessment or environment and protect project files because they may contain cookies, tokens, request bodies, and personal data. Configure the browser proxy and Burp CA only in a dedicated testing browser/profile. Do not install the CA globally unless there is a specific reviewed requirement. Keep project backups encrypted and access-controlled.
