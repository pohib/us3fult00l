# Data sources

| Source | Intended use | Status and interpretation |
|---|---|---|
| NVD CVE API 2.0 | Exact CVE lookup, CVSS score/version/vector, CPE applicability and bounded product/version keyword search | Implemented; the selected CVSS version/vector are preserved; keyword results are low-confidence leads, not proof of affected status |
| CISA KEV JSON | Known-exploited catalog membership and required-action metadata | Implemented; KEV means exploitation is known in the wild, not that the scanned host is vulnerable |
| NVD CVE references | Public references tagged Exploit | Implemented; links are unvalidated |
| Exploit-DB CSV index | Map CVE IDs to public exploit metadata and EDB entry URLs | Implemented; metadata only, exploit files are not downloaded |
| GitHub repository search | Find public repositories mentioning a CVE | Implemented; repository matches are unvalidated PoC candidates |
| OSV API | Package and ecosystem advisories, including affected version ranges | Planned |
| GitHub Advisory Database | Package vulnerability advisories | Planned |
| Vendor advisories | Backports, fixed package revisions, product-specific status | Planned; prefer vendor data for distro packages |

Every source adapter must retain the original record identifier, URL, retrieval time, and relevant evidence fields. If a source is unavailable, the report must say so rather than silently treating missing data as a negative result.

## Source boundaries

APTT retrieves vulnerability metadata and public reference links only. It does not clone repositories, download exploit source files, execute PoCs, or validate exploitability. A public exploit reference, even when Exploit-DB marks an entry as verified, is not proof that the code is safe, reliable, or applicable to the observed host.
