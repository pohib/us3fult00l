# Data sources

| Source | Intended use | Notes |
|---|---|---|
| NVD CVE API 2.0 | CVE records, CPE configurations, CVSS | Rate limits apply; API key optional |
| CISA KEV JSON | Known-exploited catalog membership | KEV membership means CISA lists the CVE as exploited in the wild |
| OSV API | Package and ecosystem advisories | Strong fit for libraries and package inventories |
| GitHub Advisory Database | Package vulnerability advisories | Public endpoints and rate limits vary |
| Vendor advisories | Backports, fixed package revisions, product-specific status | Prefer vendor data for distro packages |
| Public PoC indexes | References to public proof-of-concept code | Presence does not establish safety or reliability |

Every source adapter must retain the original record identifier, URL, retrieval time, and relevant evidence fields. If a source is unavailable, the report must say so rather than silently treating missing data as a negative result.
