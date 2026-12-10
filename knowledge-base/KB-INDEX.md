# APTT Knowledge Base — Master Index

Start with Core protocols. Search exact identifiers (CVE, CWE, CAPEC, ATT&CK technique, vendor advisory) before broad keywords. Offline search is required.

## Core
- [Command generation](00-KB-Core/COMMAND-GENERATION.md)
- [Evidence collection](00-KB-Core/EVIDENCE-COLLECTION.md)
- [Search protocol](00-KB-Core/SEARCH-PROTOCOL.md)
- [Source reliability](00-KB-Core/SOURCE-RELIABILITY.md)
- [Tool-output interpretation](00-KB-Core/TOOL-OUTPUT-INTERPRETATION.md)
- [Troubleshooting](00-KB-Core/TROUBLESHOOTING.md)

## Taxonomy
Blue-Team · Cloud-Security · CVE · CVSS · CWE · DevSecOps · Endpoint-Security · Frameworks · Hardware-IoT-Security · Identity-Access-Security · Infrastructure-Security · Malware-Analysis · Methodologies · MITRE · Mobile-Security · Network-Pentesting · Network-Security · OWASP · Programming · Security-Operations · Tools · Vulnerabilities · Vulnerability-Research · Wireless-Security.

## APTT linkage
Articles may link to assets, evidence, findings, recommendations, tasks, and reports. Persist KB ID, article version, and content hash used. A KB reference is provenance, not proof or permission. Category existence does not mean all planned articles are complete.


## Populated reference articles

### Vulnerability intelligence and taxonomies
- [CVE record lifecycle](CVE/CVE-RECORD-LIFECYCLE.md)
- [CVSS v4.0 scoring](CVSS/CVSS-V4.0.md)
- [CWE selection and mapping](CWE/CWE-SELECTION-AND-MAPPING.md)
- [CPE and NVD applicability](Vulnerability-Research/CPE-Matching/CPE-APPLICABILITY.md)
- [CVE research workflow](Vulnerability-Research/CVE-Research/CVE-RESEARCH-WORKFLOW.md)
- [False-positive reduction](Vulnerability-Research/False-Positives/FALSE-POSITIVE-REDUCTION.md)

### Assessment methodology
- [Evidence-led engagement lifecycle](Methodologies/Penetration-Testing/ENGAGEMENT-ASSESSMENT-LIFECYCLE.md)
- [Evidence-linked reporting](Methodologies/Reporting/EVIDENCE-LINKED-REPORTING.md)
- [Network discovery and coverage](Network-Pentesting/Network-Discovery/NETWORK-DISCOVERY-AND-COVERAGE.md)

### Tool references
- [Nmap index](Tools/Nmap/00-INDEX.md) — host discovery, TCP scanning, service/version detection, OS fingerprinting, NSE, UDP, firewall states, output, troubleshooting.
- [NetExec](Tools/NetExec/00-INDEX.md) — installation, protocol/target selection, SMB, LDAP/Active Directory, credential handling, workspaces, evidence, impact, troubleshooting.
- [BloodHound](Tools/BloodHound/00-INDEX.md) — CE architecture, SharpHound collection planning, ingestion quality, graph/attack-path analysis, AD assessment, APTT integration.
- [OWASP ZAP](Tools/OWASP-ZAP/00-INDEX.md) — proxy setup, crawling/passive scan, active scan policy, contexts/authentication, automation/API, alerts, reports, XML import.
- [Impacket](Tools/Impacket/00-INDEX.md) — protocol architecture, SMB/RPC, LDAP/Kerberos, remote-execution/credential-access risk, evidence, troubleshooting.


### Tool chapter sets
- [Burp Suite](Tools/Burp-Suite/00-INDEX.md) — Proxy, HTTP history/Site Map, Scope, Repeater, Intruder, Decoder/Comparer, Sequencer/WebSockets, API/authentication, Scanner, troubleshooting.
- [FFUF](Tools/FFUF/00-INDEX.md) — installation, wordlists, discovery, matching/filtering, parameter/header/auth fuzzing, vhosts, recursion, output, troubleshooting.
- [Nmap](Tools/Nmap/00-INDEX.md) — discovery, TCP/UDP scanning, service and OS fingerprinting, NSE, filtering, output, troubleshooting.

- [Metasploit Framework](Tools/Metasploit/00-INDEX.md) — architecture, workspaces, module research, auxiliary/exploit concepts, sessions, Meterpreter, pivoting, troubleshooting.
- [Nikto](Tools/Nikto/00-INDEX.md) — web server checks, tuning/plugins, authentication, TLS, virtual hosts, output, result triage.
- [Nuclei](Tools/Nuclei/00-INDEX.md) — templates, target input, filtering, rate limits, workflows, output, troubleshooting.
- [SQLmap](Tools/SQLmap/00-INDEX.md) — request setup, detection techniques, DBMS fingerprinting, safe evidence, sessions, troubleshooting.


### Web application vulnerabilities and frameworks
- [Authentication](Vulnerabilities/Authentication/AUTHENTICATION-TESTING.md)
- [Authorization](Vulnerabilities/Authorization/AUTHORIZATION-TESTING.md)
- [CSRF](Vulnerabilities/CSRF/CSRF-VALIDATION.md)
- [File upload](Vulnerabilities/File-Upload/FILE-UPLOAD-TESTING.md)
- [IDOR/BOLA](Vulnerabilities/IDOR-BOLA/IDOR-BOLA-TESTING.md)
- [Path traversal](Vulnerabilities/Path-Traversal/PATH-TRAVERSAL-TESTING.md)
- [Session management](Vulnerabilities/Session-Management/SESSION-MANAGEMENT-TESTING.md)
- [SQL injection](Vulnerabilities/SQL-Injection/SQL-INJECTION-VALIDATION.md)
- [SSRF](Vulnerabilities/SSRF/SSRF-VALIDATION.md)
- [SSTI](Vulnerabilities/SSTI/SSTI-VALIDATION.md)
- [XSS](Vulnerabilities/XSS/XSS-VALIDATION.md)
- [XXE](Vulnerabilities/XXE/XXE-VALIDATION.md)
- [Django security assessment](Frameworks/Django/Security/DJANGO-SECURITY-ASSESSMENT.md)
- [Django REST Framework authentication and permissions](Frameworks/Django/REST-Framework/DRF-AUTHENTICATION-AND-PERMISSIONS.md)
- [Django deployment security checklist](Frameworks/Django/Documentation/DJANGO-DEPLOYMENT-SECURITY-CHECKLIST.md)
- [FastAPI security review](Frameworks/FastAPI/FASTAPI-SECURITY-REVIEW.md)


## Cloud, identity, infrastructure, and mobile assessments
- [AWS IAM least-privilege assessment](Cloud-Security/AWS/IAM-LEAST-PRIVILEGE.md)
- [Google Cloud IAM and workload identity assessment](Cloud-Security/GCP/GCP-IAM-AND-WORKLOAD-IDENTITY-ASSESSMENT.md)
- [Linux endpoint security assessment](Endpoint-Security/Linux-Workstations/LINUX-ENDPOINT-SECURITY-ASSESSMENT.md)
- [Active Directory security assessment](Endpoint-Security/Active-Directory/AD-SECURITY-ASSESSMENT.md)
- [LDAP signing, TLS, and channel-binding assessment](Identity-Access-Security/LDAP/LDAP-SIGNING-AND-CHANNEL-BINDING.md)
- [Docker Engine security assessment](Infrastructure-Security/Docker/DOCKER-ENGINE-SECURITY.md)
- [Kubernetes security assessment](Infrastructure-Security/Kubernetes/KUBERNETES-SECURITY-ASSESSMENT.md)
- [Mobile application security assessment with MASVS](Mobile-Security/Mobile-Application-Testing/MOBILE-APP-TESTING-MASVS.md)


## Detection engineering, software supply chain, IoT, and wireless
- [Security log management and detection assessment](Blue-Team/SIEM/LOG-MANAGEMENT-AND-DETECTION.md)
- [Software composition and supply-chain security assessment](DevSecOps/SCA/SOFTWARE-SUPPLY-CHAIN-ASSESSMENT.md)
- [IoT device cybersecurity assessment](Hardware-IoT-Security/IoT/DEVICE-CYBERSECURITY-ASSESSMENT.md)
- [Wi-Fi security assessment](Wireless-Security/WiFi/WIFI-SECURITY-ASSESSMENT.md)
- [Bluetooth Low Energy security assessment](Wireless-Security/Bluetooth-BLE/BLUETOOTH-LE-SECURITY-ASSESSMENT.md)


### Frameworks, network, detection, and code analysis
- [ATT&CK technique mapping](MITRE/ATT-CK/ATTACK-TECHNIQUE-MAPPING.md)
- [CAPEC attack patterns](MITRE/CAPEC/CAPEC-ATTACK-PATTERNS.md)
- [D3FEND defensive mapping](MITRE/D3FEND/D3FEND-DEFENSIVE-MAPPING.md)
- [OWASP WSTG assessment workflow](OWASP/WSTG/WEB-SECURITY-TESTING-GUIDE-WORKFLOW.md)
- [TLS configuration assessment](Network-Security/TLS-SSL/TLS-CONFIGURATION-ASSESSMENT.md)
- [Security logging and event validation](Blue-Team/EDR/SECURITY-LOGGING-AND-EVENT-VALIDATION.md)
- [Secure Python code review](Programming/Python/SECURE-PYTHON-CODE-REVIEW.md)
- [Safe static malware triage](Malware-Analysis/Static-Analysis/SAFE-STATIC-MALWARE-TRIAGE.md)


### API, endpoint, DNS, and incident-response assessments
- [OWASP API Security assessment](OWASP/API-SECURITY/API-SECURITY-ASSESSMENT.md)
- [Incident response evidence workflow](Security-Operations/Incident-Response/INCIDENT-RESPONSE-EVIDENCE-WORKFLOW.md)
- [Windows endpoint security assessment](Endpoint-Security/Windows-Workstations/WINDOWS-ENDPOINT-SECURITY-ASSESSMENT.md)
- [DNS infrastructure security assessment](Network-Security/DNS/DNS-SECURITY-ASSESSMENT.md)


### Identity, cloud, delivery pipelines, and hunting
- [Kerberos authentication and delegation assessment](Identity-Access-Security/Kerberos/KERBEROS-SECURITY-ASSESSMENT.md)
- [Microsoft Entra ID privileged access assessment](Cloud-Security/Azure/ENTRA-ID-PRIVILEGED-ACCESS-ASSESSMENT.md)
- [CI/CD pipeline security assessment](DevSecOps/CI-CD/CI-CD-PIPELINE-SECURITY-ASSESSMENT.md)
- [Evidence-driven threat hunting workflow](Security-Operations/Threat-Hunting/THREAT-HUNTING-WORKFLOW.md)
