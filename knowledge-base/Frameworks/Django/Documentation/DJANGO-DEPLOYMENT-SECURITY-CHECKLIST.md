---
kb_id: aptt.frameworks.django.deployment-checklist
title: Django deployment security checklist
category: Frameworks/Django/Documentation
tags: [django, deployment, configuration]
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

# Django deployment security checklist

Use the official deployment checklist for the exact Django release, not development documentation by default. Review SECRET_KEY secrecy/rotation, DEBUG=False, ALLOWED_HOSTS, HTTPS, secure cookies, CSRF_TRUSTED_ORIGINS, database/network configuration, static/media handling, error reporting, logging, caching, and production WSGI/ASGI server. Run manage.py check --deploy with production settings and preserve its output. Development convenience settings are not automatically safe in production. Record Django version and deployment assumptions.
