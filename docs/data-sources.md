# Data sources

| Source | Intended use | Status and interpretation |
|---|---|---|
| NVD CVE API 2.0 | Exact CVE lookup, CVSS score/version/vector, CPE configuration applicability and bounded product/version keyword search | Implemented. CPE configuration trees are evaluated conservatively; keyword matches are low-confidence leads, not proof of affected status. Query budgets and per-service/component lookup states preserve failed, deferred and partial results. |
| CISA KEV JSON | Known-exploited catalog membership and required-action metadata | Implemented. KEV means exploitation is known in the wild, not that the scanned host or component is vulnerable. |
| NVD CVE references | Public references tagged Exploit | Implemented. References are metadata and are not independently validated. |
| Exploit-DB CSV index | Map CVE IDs to public exploit metadata and EDB entry URLs | Implemented. Metadata only; exploit files are not downloaded. |
| GitHub repository search | Find public repositories mentioning a CVE | Implemented. Repository matches are unvalidated PoC candidates, not reviewed or executable PoCs. |
| OSV API | Package/ecosystem advisories and affected-version ranges from exact PURL/version evidence | Implemented. Includes supported generic and distro-specific package mappings; unsupported or ambiguous package identities remain unqueried/unknown. OSV advisories remain distinct from NVD CVE records. |
| Red Hat CSAF VEX | Red Hat per-CVE vendor status, RPM package identity, product stream and fixed-build applicability | Partially implemented. Integrated for supported Red Hat RPM components with explicit product/CPE identity and package matching. Other vendors and unsupported/ambiguous product streams are not covered by this adapter. |
| GitHub Advisory Database | Package vulnerability advisories | Planned. Not currently queried by APTT. |
| Other vendor advisories | Backports, fixed package revisions and product-specific status beyond supported Red Hat CSAF VEX | Planned / partial coverage. Prefer vendor data for distro packages when an applicable adapter exists; absence of a vendor record is not a negative result. |

Every source adapter must retain the original record identifier, URL, retrieval time, and relevant evidence fields. Source unavailability, rate limits, unsupported identities, query-budget deferrals and completed empty results are distinct states. A failed or deferred lookup must never be reported as a successful no-match.

## CVE applicability boundaries

- A scanner-reported CVE ID is a lead to enrich, not proof that the deployed component is affected.
- A CPE lookup result is evaluated against supplied CPE/configuration evidence; incomplete host inventory, ambiguous CPEs, version conflicts and distribution backports remain explicit uncertainty.
- PURL-based OSV research requires an exact, supported package identity/version. Distro package matching preserves ecosystem, release, architecture and source/binary identity where supported.
- Red Hat CSAF VEX preserves the vendor raw status separately from APTT-derived package applicability. Unknown, under-investigation, mismatched product streams and unsupported EVR comparisons remain unknown.
- CISA KEV and public PoC references enrich prioritization; neither establishes applicability or exploitability.

## Source boundaries

APTT retrieves vulnerability metadata and public reference links only. It does not clone repositories, download exploit source files, execute PoCs, or validate exploitability. A public exploit reference, even when Exploit-DB marks an entry as verified, is not proof that the code is safe, reliable, or applicable to the observed host.