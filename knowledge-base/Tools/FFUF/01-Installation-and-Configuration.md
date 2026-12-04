---
kb_id: aptt.tools.ffuf.installation
title: FFUF installation and configuration
category: Tools/FFUF
tags: [ffuf, web, fuzzing]
status: reviewed
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: 2026-12-04
review_interval_days: 180
sources:
  - title: ffuf official project documentation
    publisher: ffuf project
    url: https://github.com/ffuf/ffuf
    source_type: primary
    accessed: 2026-12-04
    reliability: high
  - title: ffuf wiki
    publisher: ffuf project
    url: https://github.com/ffuf/ffuf/wiki
    source_type: primary
    accessed: 2026-12-04
    reliability: high
---

# FFUF installation and configuration

Use the official ffuf release/package instructions for the target OS and pin or record the exact version. Verify the binary source, release checksum/signature where published, architecture, and `ffuf -V` output. Keep wordlists in a controlled local directory and record their origin/version/hash. Do not copy untrusted binaries or wordlists into the APTT installation. Defaults such as concurrency and rate behavior can change between releases; inspect `ffuf -h` for the installed build. APTT currently has no ffuf execution adapter; this chapter is reference-only.
