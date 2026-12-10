---
kb_id: aptt.frameworks.drf.auth-permissions
title: Django REST Framework authentication and permissions
category: Frameworks/Django/REST-Framework
tags: [django-rest-framework, api, authz]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: Django REST framework Permissions
    publisher: Encode
    url: https://www.django-rest-framework.org/api-guide/permissions/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: Django REST framework Authentication
    publisher: Encode
    url: https://www.django-rest-framework.org/api-guide/authentication/
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# Django REST Framework authentication and permissions

DRF authentication associates credentials with request.user/request.auth; permission classes determine whether the request is allowed. Review DEFAULT_AUTHENTICATION_CLASSES and DEFAULT_PERMISSION_CLASSES, then per-view overrides. Object-level permission checks are not automatically applied to every object in list querysets; filter querysets explicitly. Custom views overriding get_object or retrieval logic must call object permission checks. Creation authorization needs separate checks. Test roles and object ownership using synthetic data; a successful authentication response does not establish access rights.
