# APTT Knowledge Base

## Purpose

The APTT Knowledge Base is an offline-first Markdown corpus for cybersecurity concepts, assessment methodology, tools, evidence interpretation, and vulnerability research. It is included with the project and available through the CLI without PostgreSQL, the local API, Docker, external network access, or an LLM. Desktop integration is deferred with the GUI workstream.

The canonical corpus is in the repository's `knowledge-base/` directory. The root `KB-INDEX.md` is the master navigation index. The seven documents under `00-KB-Core/` define cross-domain operating rules.

The installed Linux/macOS launcher uses host `python3`, and the Windows launcher uses `py -3`, to run the KB-only CLI directly with the Python standard library. This path does not start Docker, PostgreSQL, the API, or the Worker. If host Python is unavailable, the launcher falls back to a one-shot CLI container without starting application services; that fallback requires Docker.

## CLI

Current commands:

```bash
# List top-level categories and article counts
aptt kb categories

# Search locally; all terms must match
aptt kb search "CVE KEV" --limit 20

# Restrict by category or tag
aptt kb search "Nmap filtered" --category Tools/Nmap
aptt kb search "session" --tag authentication

# Read by stable article ID or relative Markdown path
aptt kb show aptt.core.command-generation
aptt kb show Tools/Nmap/02-Port-Scanning.md

# List sources recorded in an article's YAML front matter
aptt kb sources aptt.tools.nmap.port-scanning

# Validate metadata and local Markdown links
aptt kb validate
```

Search uses deterministic local text matching and returns the article ID, title, path, status, score, and snippet. JSON output is available where supported with `--json`.

## Future desktop integration

The target desktop application may expose a separate **Knowledge Base** workspace with category browsing, local search, article reading, metadata and source references. This is a design target only; no supported GUI workflow or package is currently released. KB browsing must remain independent of Project/Engagement selection and must not mutate assessment records.

## Article metadata and review

Substantive articles use YAML front matter with a stable `kb_id`, title, category, tags, status, version, created/updated/reviewed dates, review interval, and source records. Each source record includes title, publisher, URL, source type, access date, and reliability.

Status values:
- `draft`: incomplete or not yet reviewed;
- `reviewed`: claims and sources have been checked;
- `deprecated`: superseded guidance retained for traceability;
- `historical`: useful only for a clearly identified older version/context.

A category README or index is navigation scaffolding, not proof that the topic is fully documented. Tool chapters must distinguish documented tool behavior from APTT adapter capabilities.

## APTT-specific boundaries

- Core deterministic logic owns evidence-gap analysis, next-step selection, command construction, and task orchestration.
- A KB example command is operator guidance unless a matching APTT execution profile is implemented and registered.
- KB content cannot change Scope, action/impact policy, approval requirements, or finding states.
- A CVE/CWE/CVSS/KEV/PoC reference is not proof that a particular asset is affected or exploitable.
- The current Worker supports only explicitly implemented profiles; the Nmap adapter does not make all Nmap options executable.
- Legal permission remains the operator's responsibility.

## Corpus expansion

The taxonomy is populated in batches. The initial Core, CVE/CVSS/CWE, vulnerability research, methodology, network discovery, 12 web vulnerability classes, Django/DRF/FastAPI security, and all seven supplied multi-file tool chapter sets (Burp Suite, FFUF, Metasploit, Nikto, Nmap, Nuclei, SQLmap) are present. Remaining framework, cloud, endpoint, identity, mobile, wireless, IoT, DevSecOps, Blue Team/SecOps, malware, and tool chapters are still being authored and reviewed. OWASP ZAP content remains deferred until the APTT platform work is complete, as previously agreed.
