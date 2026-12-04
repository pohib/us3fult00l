---
kb_id: aptt.frameworks.django.security
title: Django security assessment
category: Frameworks/Django/Security
tags: [django, python, web-security]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: Django Security documentation
    publisher: Django Software Foundation
    url: https://docs.djangoproject.com/en/6.0/topics/security/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: Django Deployment Checklist
    publisher: Django Software Foundation
    url: https://docs.djangoproject.com/en/5.1/howto/deployment/checklist/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Django security assessment

Review Django deployment settings against the exact supported Django version and deployment topology. Check DEBUG, SECRET_KEY management, ALLOWED_HOSTS, HTTPS redirect/HSTS, secure session and CSRF cookies, trusted origins, middleware ordering, password validation, admin exposure, file uploads, static/media separation, database privileges, logging, and dependency patch level. Run Django's deployment checks with production settings. Do not infer settings from a version banner; obtain configuration evidence. APTT's Django testing guidance maps to concrete evidence gaps and does not assume a framework adapter exists.
