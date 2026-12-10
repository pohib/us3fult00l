---
kb_id: aptt.tools.impacket.smb-rpc-assessment
title: Impacket SMB and RPC assessment
category: Tools/Impacket
tags: [impacket, smb, rpc, windows, shares, enumeration]
status: draft
version: 1
created: 2026-12-04
updated: 2026-12-04
reviewed: null
review_interval_days: 180
sources:
  - title: Impacket
    publisher: Fortra Core Security
    url: https://www.coresecurity.com/core-labs/impacket
    source_type: primary-documentation
    accessed: 2026-12-04
    reliability: high
  - title: Impacket source repository
    publisher: Fortra
    url: https://github.com/fortra/impacket
    source_type: primary-source
    accessed: 2026-12-04
    reliability: high
---

# Impacket SMB and RPC assessment

## SMB protocol context

Impacket implements SMB client/server functionality and uses SMB as a transport for some MSRPC interfaces. SMB authentication, share access, named-pipe access, and administrative capability are distinct outcomes.

A successful SMB session does not prove that the account can read every share, access every named pipe, administer the host, or execute commands. Record the exact share, RPC interface, operation, and returned status.

## Read-only discovery

For an initial assessment, prefer protocol negotiation, server metadata, share visibility, and narrowly scoped read-only queries. Utilities such as the SMB client example and RPC endpoint discovery tools can help identify what the server exposes. Verify the installed script's help and documentation before invoking it.

For each observation, record:
- target hostname/address and port;
- negotiated SMB dialect and signing/encryption context where available;
- authentication type and redacted principal;
- share or RPC endpoint queried;
- access result and server response;
- time, tool version, and raw output.

Do not attempt file writes or remote command execution as an incidental test of share access. A write test requires an explicitly reviewed test path, a harmless marker file, cleanup plan, and separate action permission.

## RPC interface discovery

RPC endpoint mapping can identify interfaces exposed by a host. An endpoint listing is not proof that the current identity can invoke each interface or that the associated operation is permitted. Follow discovery with protocol-specific, read-only validation only when needed.

RPC over SMB may require both network reachability to SMB and access to a named pipe. Direct RPC over TCP may use endpoint mapper and dynamic ports. Firewall behavior and endpoint configuration can therefore cause partial results even when TCP/445 is reachable.

## Avoid overclaiming

- SMB reachable ≠ authenticated.
- Authenticated ≠ share-readable.
- Share-readable ≠ writable.
- RPC endpoint listed ≠ method invocable.
- Administrative group membership ≠ every remote operation succeeds.
- Remote command output ≠ persistent interactive session.

Correlate SMB/RPC evidence with Active Directory, host-local group membership, endpoint policy, and the relevant service configuration.
