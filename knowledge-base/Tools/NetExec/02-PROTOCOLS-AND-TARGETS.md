---
kb_id: aptt.tools.netexec.protocols-targets
title: NetExec protocols and target selection
category: Tools/NetExec
tags: [netexec, nxc, protocols, targets, smb, ldap, ssh, winrm]
status: draft
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: null
review_interval_days: 180
sources:
  - title: Selecting and using a protocol
    publisher: NetExec project
    url: https://www.netexec.wiki/getting-started/selecting-and-using-a-protocol
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
  - title: NetExec documentation
    publisher: NetExec project
    url: https://www.netexec.wiki/
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
---

# NetExec protocols and target selection

## Protocol model

NetExec selects a protocol as the first positional command component. The project's documentation lists protocol families including SMB, SSH, LDAP, FTP, WMI, WinRM, RDP, VNC, MSSQL, and NFS. The installed build may expose a different set or different options; always inspect `nxc --help` and `nxc <protocol> --help`.

Examples below use documentation-only names and addresses. Replace them only with targets explicitly included in the active assessment.

```bash
nxc --help
nxc smb --help
nxc ldap --help
nxc ssh --help
```

## Target selection

NetExec protocol commands accept target arguments, but target syntax and behavior are protocol- and version-dependent. Common forms documented by the project include individual hosts and target lists/ranges. Do not assume that a CIDR, hostname, IPv6 literal, or file input is accepted identically by every protocol.

Use a single explicit host for initial validation:

```bash
nxc smb 192.0.2.10
```

The address `192.0.2.10` is reserved for documentation and is not a real assessment target. The example illustrates command shape only; it is not a test result.

Before expanding to multiple targets:
1. Resolve the operator-supplied name and record the resolved address set.
2. Compare each address with the engagement's current Scope inclusions and exclusions.
3. Confirm whether DNS aliases, load balancers, NAT, or shared hosting change the target identity.
4. Check the protocol's help for target-file and range syntax.
5. Keep rate and concurrency conservative until service behavior and impact are understood.

## Protocol choice

Choose the protocol based on the evidence question, not simply because it is available:

| Protocol | Typical assessment context | Important limitation |
|---|---|---|
| SMB | Windows file sharing, host/domain metadata, share visibility | Authentication and administrative capability are separate questions |
| LDAP | Directory metadata, users, groups, domain configuration | Results depend on bind identity and directory ACLs |
| SSH | Unix/Linux service and authentication posture | Successful login does not imply root or command execution |
| WinRM/WMI | Windows remote management exposure | Remote execution capability is a higher-impact state than authentication |
| RDP | Remote desktop exposure and authentication context | A reachable port does not prove a valid interactive session |
| MSSQL | Database service exposure and access context | Query/command capability must be assessed separately |
| FTP/NFS/VNC | Protocol-specific service exposure and access | Options and evidence differ by protocol |

The table is a conceptual guide, not a guarantee that a given protocol feature is implemented in every NetExec build.

## Separate connection, authentication, and capability

Record these states independently:
- **Reachable:** a network connection to the service was established.
- **Protocol identified:** the response is consistent with the expected service.
- **Authenticated:** the server accepted the supplied identity.
- **Enumeration permitted:** the identity could read the requested object or metadata.
- **Administrative privilege:** evidence shows the identity has a defined administrative role or effective rights.
- **Remote execution:** a specific command or operation was executed and independently evidenced.
- **Interactive access:** an actual interactive session was established and observed.

Do not collapse these into a single “valid credentials” or “compromised host” label. A successful authentication does not prove local administrator, Domain Admin, arbitrary file access, or code execution.

## APTT target binding

APTT must bind any future NetExec action to the exact engagement, target identity, protocol, port, action category, and evidence gap. A multi-target NetExec invocation must not be treated as one opaque target if the Scope decision differs per host. Until a tested adapter exists, use this chapter as operator guidance and do not claim APTT enforces each target inside a manually run command.
