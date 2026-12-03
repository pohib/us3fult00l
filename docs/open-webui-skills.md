# Open WebUI Skills

This repository ships reusable, instruction-only skills under `skills/`. They do not execute commands, inspect the host filesystem, or replace executable VRE integrations.

## Import

In Open WebUI, open **Workspace → Skills**, choose the import menu, then **Import from URL** and provide:

`https://github.com/pohib/us3fult00l/tree/main/skills`

Review the import preview and select the skills to create. Import-from-URL availability depends on the Open WebUI administrator permissions.

## Recommended model binding

Open **Workspace → Models**, edit the Pentest model, and attach:

- **Kali Terminal Workflow** — default command-generation behavior; prevents unnecessary local-file discovery.
- **Scanner Output Triage** — raw Nmap, Nuclei, Nessus, ZAP, Trivy and SARIF analysis.
- **Vulnerability Intelligence** — CVE, CPE, KEV, vendor backport and PoC evidence handling.
- **Pentest Reporting** — consistent technical findings and executive summaries.

Keep these available on demand rather than binding them all permanently if context usage is a concern:

- **Web API Assessment**
- **Network Host Assessment**

## Model capabilities

For on-demand skill loading, use Native function calling, keep Builtin Tools enabled, and enable the Skills category for the model. The model needs the skill tools (view/read/search skill) to discover and load skills dynamically.

Skills are Markdown instructions, not executable tools. Do not enable Terminal or Code Interpreter merely to use these skills. VRE itself should be connected separately through its HTTP/OpenAPI tool integration; a skill cannot make an HTTP request on its own.

## Included skills

| Skill | Purpose |
|---|---|
| kali-terminal-workflow | Ordered Kali command generation and tool-selection rules |
| scanner-output-triage | Normalize and interpret scanner output |
| vulnerability-intelligence | Research CVEs, affected versions, KEV and PoC references |
| web-api-assessment | OWASP-oriented web/API test planning |
| network-host-assessment | Network, Linux, Windows, AD and wireless assessment |
| pentest-reporting | Technical findings and remediation reports |
