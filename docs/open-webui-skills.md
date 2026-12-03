# Open WebUI Skills for a Chatbot Model

This repository ships reusable, instruction-only skills under skills/. They are Markdown instructions, not agents, executable tools, or scripts. The Qwen model can remain a normal conversational chatbot.

## Import

Open Workspace → Skills → Import → Import from URL and provide:

https://github.com/pohib/us3fult00l/tree/main/skills

Review the import preview and select the skills to create. Import-from-URL may require administrator permissions.

## Recommended chatbot setup

Do not enable Terminal, Code Interpreter, Open Terminal, or autonomous task execution just to use these skills.

For a normal chat model, attach only the core skills to the Pentest model:

- Kali Terminal Workflow
- Scanner Output Triage
- Vulnerability Intelligence
- Pentest Reporting
- VRE Chatbot Integration

This keeps the everyday assistant consistent without filling its context with every specialist methodology.

Keep specialist skills available in Workspace and invoke them manually in a chat by typing $ and selecting the relevant skill:

- Active Directory Assessment
- Web API Assessment
- Network Host Assessment
- Mobile Application Security
- Wireless Security Assessment
- Cloud Security Assessment
- DevSecOps Assessment
- IoT and Firmware Security

A manually selected skill injects its instructions into the chat. The model can then explain methodology and generate commands for the user to run. It does not need to browse the filesystem or execute commands.

## Skills and function calling

Skills do not inherently require agent mode or external tool execution. With skill tools disabled, model-attached and manually selected skill content is injected into the system prompt. With built-in skill tools enabled, Open WebUI can list and load skills on demand; this is optional and is only for reading skill instructions.

If you want the strictest chatbot-only setup, leave built-in tools disabled and use model-attached core skills plus manual $ skill mentions. Note that all attached skill text is then included in the prompt for each message, so avoid attaching every specialist skill at once.

## VRE is separate

A skill cannot make HTTP requests. VRE is a separate CLI/API application:
- CLI works independently of Open WebUI and any LLM.
- HTTP API accepts raw scanner output and returns normalized services, findings, CVE intelligence, KEV status, and public PoC references.
- An OpenAPI tool connection is optional. When configured, the chatbot can request a VRE analysis; it still does not receive terminal execution capability.

## Included skills

| Skill | Purpose |
|---|---|
| kali-terminal-workflow | Ordered Kali command generation and tool-selection rules |
| scanner-output-triage | Normalize and interpret scanner output |
| vulnerability-intelligence | Research CVEs, affected versions, KEV and PoC references |
| web-api-assessment | OWASP-oriented web/API test planning |
| network-host-assessment | Network and host assessment |
| pentest-reporting | Technical findings and remediation reports |
| active-directory-assessment | AD identity, Kerberos, delegation, ACLs and trusts |
| mobile-application-security | Android/iOS application review |
| wireless-security-assessment | Wi-Fi configuration and segmentation |
| cloud-security-assessment | AWS, Azure and GCP posture |
| devsecops-assessment | CI/CD, containers, dependencies and IaC |
| iot-firmware-security | IoT devices, firmware and hardware trust boundaries |
| vre-chatbot-integration | Use the connected VRE API from chat without terminal execution |
