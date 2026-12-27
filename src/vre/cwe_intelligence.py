"""Deterministic CWE mapping and weakness-indicator hypotheses for Planner findings."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Sequence
from dataclasses import dataclass

from vre.core.models import Finding
from vre.core.structured_evidence import extract_structured_security_metadata

_CWE_ID_RE = re.compile(r"^CWE-(\d+)$", re.IGNORECASE)
_CWE_VERSION_RE = re.compile(r"^\d+\.\d+(?:\.\d+)?$")
CWE_LIST_VERSION = "5.0"


@dataclass(frozen=True, slots=True)
class CweHypothesis:
    cwe_id: str
    label: str
    knowledge_base_ref: str
    missing_evidence: tuple[str, ...]
    validation_guidance: str
    confidence: str = "low"
    evidence_provenance: tuple[str, ...] = ()
    cwe_list_version: str | None = CWE_LIST_VERSION
    domain: str = "general"
    preconditions: tuple[str, ...] = ()
    alternative_explanations: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class _Rule:
    cwe_id: str
    label: str
    kb_ref: str
    patterns: tuple[re.Pattern[str], ...]
    missing: tuple[str, ...]
    guidance: str


_RULES = (
    _Rule(
        "CWE-352",
        "Cross-site request forgery",
        "aptt.vuln.csrf",
        (
            re.compile(r"\bcsrf\b", re.I),
            re.compile(r"cross[- ]site request forgery", re.I),
            re.compile(r"anti[- ]csrf", re.I),
        ),
        (
            "cookie authentication behavior",
            "state-changing request and token/Origin validation evidence",
            "cross-site reproduction preconditions and a controlled validation result",
        ),
        "Compare a state-changing request with and without CSRF controls using a "
        "test account and reversible action.",
    ),
    _Rule(
        "CWE-639",
        "Authorization bypass through user-controlled object key",
        "aptt.vuln.idor-bola",
        (
            re.compile(r"\bidor\b", re.I),
            re.compile(r"\bbola\b", re.I),
            re.compile(r"broken object[- ]level authorization", re.I),
            re.compile(r"object[- ]level authorization", re.I),
        ),
        (
            "two principals with distinct object ownership",
            "the same object request under both principals",
            "response/body or state-difference evidence proving cross-principal access",
        ),
        "Compare access to a synthetic object under two distinct test principals; "
        "changing an identifier alone is not confirmation.",
    ),
    _Rule(
        "CWE-862",
        "Missing authorization",
        "aptt.vuln.authorization",
        (
            re.compile(r"\bmissing authorization\b", re.I),
            re.compile(r"\bno authorization (?:check|control|enforcement)\b", re.I),
            re.compile(r"\bauthorization (?:check|control) is missing\b", re.I),
            re.compile(r"\babsence of authorization\b", re.I),
            re.compile(r"\bwithout authorization checks?\b", re.I),
            re.compile(r"\bmissing access[- ]control check\b", re.I),
        ),
        (
            "the operation and resource that should require an authorization decision",
            "the expected policy for the requesting principal and the observed "
            "enforcement path",
            "a controlled request showing the operation succeeds without the "
            "required authorization check",
        ),
        "Compare the same protected operation using an authorized principal and a "
        "principal that should be denied; verify the server-side enforcement path and "
        "resulting data or state, not only the HTTP status.",
    ),
    _Rule(
        "CWE-863",
        "Incorrect authorization",
        "aptt.vuln.authorization",
        (
            re.compile(r"\bincorrect authorization\b", re.I),
            re.compile(r"\bimproper authorization\b", re.I),
            re.compile(r"\bincorrect access[- ]control\b", re.I),
            re.compile(r"\bflawed authorization (?:logic|check)\b", re.I),
            re.compile(r"\bauthorization check is incorrectly implemented\b", re.I),
        ),
        (
            "the intended authorization policy for the principal, action, and resource",
            "the actual policy decision and the code/configuration path producing it",
            "a repeatable policy mismatch using controlled principals and synthetic resources",
        ),
        "Build a principal/action/resource matrix and compare expected policy decisions "
        "with observed server-side results; distinguish a missing check from a check "
        "that evaluates the wrong identity, role, relationship, or condition.",
    ),
    _Rule(
        "CWE-89",
        "SQL injection",
        "aptt.vuln.sqli",
        (
            re.compile(r"\bsql[\s_-]*injection\b", re.I),
            re.compile(r"\bsqli\b", re.I),
        ),
        (
            "affected parameter and request context",
            "repeatable differential evidence that input changes SQL behavior",
            "database/query context or equivalent corroborating evidence",
        ),
        "Use bounded, non-destructive differential checks; database error text alone "
        "is insufficient.",
    ),
    _Rule(
        "CWE-79",
        "Cross-site scripting",
        "aptt.vuln.xss",
        (
            re.compile(r"\bxss\b", re.I),
            re.compile(r"cross[- ]site scripting", re.I),
        ),
        (
            "attacker-controlled source and browser interpretation sink",
            "output context and encoding/sanitization behavior",
            "rendered-browser evidence showing executable interpretation rather than "
            "reflection alone",
        ),
        "Trace controlled input to a browser sink and use inert markers/harmless proof "
        "in a test account.",
    ),
    _Rule(
        "CWE-918",
        "Server-side request forgery",
        "aptt.vuln.ssrf",
        (
            re.compile(r"\bssrf\b", re.I),
            re.compile(r"server[- ]side request forgery", re.I),
        ),
        (
            "input-controlled server-side fetch feature",
            "controlled callback evidence linking the request to the server",
            "scheme, DNS, redirect, and egress-control behavior",
        ),
        "Use only an assessor-controlled callback endpoint; accepting a URL is not "
        "proof of server-side fetching.",
    ),
    _Rule(
        "CWE-22",
        "Path traversal",
        "aptt.vuln.path-traversal",
        (
            re.compile(r"path traversal", re.I),
            re.compile(r"directory traversal", re.I),
        ),
        (
            "affected file/path parameter and server-side file operation",
            "normalization/decoding behavior",
            "controlled test-file access evidence",
        ),
        "Use a harmless known test file in a lab; do not read secrets or "
        "operating-system files.",
    ),
    _Rule(
        "CWE-287",
        "Improper authentication",
        "aptt.vuln.authentication",
        (
            re.compile(r"authentication bypass", re.I),
            re.compile(r"improper authentication", re.I),
            re.compile(r"authentication weakness", re.I),
        ),
        (
            "authentication mechanism and expected identity",
            "request/response evidence across valid and invalid states",
            "repeatable proof that an unauthenticated or incorrect principal gains "
            "authenticated capabilities",
        ),
        "Compare controlled valid/invalid authentication flows; a generic success "
        "status is not proof of bypass.",
    ),

    _Rule(
        "CWE-78",
        "Improper neutralization of special elements used in an OS command",
        "aptt.cwe.selection-mapping",
        (
            re.compile(r"\bos command injection\b", re.I),
            re.compile(r"\bshell command injection\b", re.I),
            re.compile(r"\bcommand injection vulnerability\b", re.I),
        ),
        (
            "the input source and server-side process invocation path",
            "whether untrusted input reaches a shell or command argument",
            "a harmless controlled marker demonstrating command interpretation",
        ),
        "Trace the input into the process API and distinguish shell interpretation "
        "from safe argument-vector execution; use only inert markers in a lab.",
    ),
    _Rule(
        "CWE-1336",
        "Improper neutralization of special elements used in a template engine",
        "aptt.vuln.ssti",
        (
            re.compile(r"\bserver[- ]side template injection\b", re.I),
            re.compile(r"\bssti\b", re.I),
        ),
        (
            "the template engine and server-side rendering context",
            "evidence that untrusted input is evaluated as template syntax",
            "a harmless expression result distinguishable from literal reflection",
        ),
        "Identify the template engine and compare a literal marker with a harmless "
        "arithmetic expression; do not escalate to file or command access as proof.",
    ),
    _Rule(
        "CWE-611",
        "Improper restriction of XML external entity reference",
        "aptt.vuln.xxe",
        (
            re.compile(r"\bxxe\b", re.I),
            re.compile(r"\bxml external entit(?:y|ies)\b", re.I),
            re.compile(r"\bexternal dtd resolution\b", re.I),
        ),
        (
            "the XML parser and content-processing path",
            "DTD and external-entity resolution configuration",
            "controlled evidence that an external entity is resolved",
        ),
        "Use a harmless local test entity or assessor-controlled callback; never "
        "reference local secrets or internal network services.",
    ),
    _Rule(
        "CWE-434",
        "Unrestricted upload of file with dangerous type",
        "aptt.vuln.file-upload",
        (
            re.compile(r"\bunrestricted file upload\b", re.I),
            re.compile(r"\barbitrary file upload\b", re.I),
            re.compile(r"\bdangerous file type upload\b", re.I),
        ),
        (
            "the upload validation policy and accepted file types",
            "server-side storage and retrieval behavior for a harmless test file",
            "evidence that a prohibited type is accepted or interpreted unsafely",
        ),
        "Use harmless non-executable files and verify extension, content, storage, "
        "retrieval, and serving behavior; do not upload malware or destructive polyglots.",
    ),
    _Rule(
        "CWE-601",
        "URL redirection to untrusted site",
        "aptt.cwe.selection-mapping",
        (
            re.compile(r"\bopen redirect(?:ion)?\b", re.I),
            re.compile(r"\bunvalidated redirect\b", re.I),
            re.compile(r"\buntrusted redirect target\b", re.I),
        ),
        (
            "the redirect parameter and server-side redirect construction",
            "allowlist and canonicalization behavior for redirect destinations",
            "a controlled redirect to an assessor-owned test destination",
        ),
        "Use an assessor-controlled destination and inspect redirect handling; "
        "distinguish a client-side link from a server-generated redirect.",
    ),
    _Rule(
        "CWE-384",
        "Session fixation",
        "aptt.vuln.session-management",
        (
            re.compile(r"\bsession fixation\b", re.I),
            re.compile(r"\bsession identifier not rotated\b", re.I),
            re.compile(r"\bsession id remains unchanged after authentication\b", re.I),
        ),
        (
            "session identifier before and after authentication",
            "rotation behavior after login and privilege changes",
            "controlled evidence that a pre-authentication session remains authenticated",
        ),
        "Compare session identifiers across anonymous-to-authenticated transitions "
        "using dedicated accounts; redact token values in stored evidence.",
    ),
    _Rule(
        "CWE-613",
        "Insufficient session expiration",
        "aptt.vuln.session-management",
        (
            re.compile(r"\binsufficient session expiration\b", re.I),
            re.compile(r"\bsession does not expire\b", re.I),
            re.compile(r"\bexpired session remains valid\b", re.I),
            re.compile(r"\bsession timeout weakness\b", re.I),
        ),
        (
            "documented idle and absolute session lifetime expectations",
            "session validity observations after logout, timeout, and credential reset",
            "repeatable evidence that a session remains usable beyond its policy lifetime",
        ),
        "Test idle/absolute expiry and revocation with a dedicated account; do not "
        "store raw session tokens in reports or logs.",
    ),
    _Rule(
        "CWE-200",
        "Exposure of sensitive information to an unauthorized actor",
        "aptt.cwe.selection-mapping",
        (
            re.compile(r"\bsensitive information exposure\b", re.I),
            re.compile(r"\bsensitive data exposure\b", re.I),
            re.compile(r"\bconfidential data disclosure\b", re.I),
        ),
        (
            "the data classification and intended access policy",
            "the response, storage, or log location exposing the data",
            "evidence that an unauthorized principal can access the specific data",
        ),
        "Identify the data and intended audience, then verify access with controlled "
        "principals; avoid collecting unnecessary sensitive content.",
    ),
    _Rule(
        "CWE-209",
        "Generation of error message containing sensitive information",
        "aptt.cwe.selection-mapping",
        (
            re.compile(r"\bsensitive information in error message\b", re.I),
            re.compile(r"\bverbose error disclosure\b", re.I),
            re.compile(r"\bstack trace disclosure\b", re.I),
            re.compile(r"\bdebug traceback exposed\b", re.I),
        ),
        (
            "the error condition and response visible to an untrusted caller",
            "whether the message exposes paths, queries, secrets, or internal state",
            "a reproducible error response with sensitive details safely redacted",
        ),
        "Trigger a benign error and inspect the response for internal implementation "
        "details; redact secrets and distinguish harmless framework metadata.",
    ),
    _Rule(
        "CWE-306",
        "Missing authentication for critical function",
        "aptt.vuln.authentication",
        (
            re.compile(r"\bmissing authentication for (?:a )?critical function\b", re.I),
            re.compile(r"\bunauthenticated access to (?:a )?protected operation\b", re.I),
            re.compile(r"\bcritical endpoint without authentication\b", re.I),
        ),
        (
            "the operation's authentication requirement and intended caller identity",
            "the server-side authentication enforcement path",
            "a controlled unauthenticated request demonstrating protected functionality",
        ),
        "Compare unauthenticated and authenticated requests to a synthetic or "
        "reversible protected operation; distinguish authentication from authorization.",
    ),
    _Rule(
        "CWE-798",
        "Use of hard-coded credentials",
        "aptt.vuln.authentication",
        (
            re.compile(r"\bhard[- ]coded (?:passwords?|credentials?|secrets?)\b", re.I),
            re.compile(r"\bembedded default credentials\b", re.I),
            re.compile(r"\bcredentials embedded in (?:source|binary|image)\b", re.I),
            re.compile(
                r"\bdefault credentials (?:on|for) (?:the )?(?:device|firmware|router|appliance)\b",
                re.I,
            ),
            re.compile(
                r"\b(?:default database credentials|default credentials (?:for|on) "
                r"(?:the )?(?:database|db|postgres(?:ql)?|mysql|mariadb|mongodb|redis))\b",
                re.I,
            ),
            re.compile(r"\bdefault snmp community string\b", re.I),
        ),
        (
            "the credential location and affected build or deployment artifact",
            "whether the value is active, privileged, and shared across deployments",
            "safe validation of credential exposure without disclosing or reusing secrets",
        ),
        "Record the secret's location and exposure metadata without copying its value; "
        "validate status through the approved secret-management process.",
    ),
    _Rule(
        "CWE-256",
        "Plaintext storage of a password",
        "aptt.vuln.authentication",
        (
            re.compile(r"\bplaintext password storage\b", re.I),
            re.compile(r"\bpassword stored in plaintext\b", re.I),
            re.compile(r"\bcleartext password (?:storage|in configuration)\b", re.I),
            re.compile(r"\bpasswords? stored in cleartext\b", re.I),
        ),
        (
            "the exact password storage location and affected application component",
            "whether the stored value is a password rather than another credential type",
            "code or configuration evidence showing a password is stored reversibly "
            "or in plaintext",
        ),
        "Inspect password storage code and configuration without copying real values; "
        "verify whether a one-way password hash is used and whether access to the "
        "underlying store is appropriately restricted.",
    ),
    _Rule(
        "CWE-522",
        "Insufficiently protected credentials",
        "aptt.vuln.authentication",
        (
            re.compile(r"\binsufficiently protected credentials\b", re.I),
            re.compile(r"\bcredentials stored without encryption\b", re.I),
            re.compile(r"\bcredentials transmitted without encryption\b", re.I),
            re.compile(r"\binsecure credential transport\b", re.I),
            re.compile(r"\bcredentials exposed in transit\b", re.I),
        ),
        (
            "the credential storage or transport mechanism",
            "hashing, encryption, key-management, and access-control properties",
            "configuration or code evidence showing inadequate credential protection",
        ),
        "Inspect storage and transport controls without retrieving real user passwords; "
        "verify password-hash algorithms and key handling from configuration/code evidence.",
    ),
    _Rule(
        "CWE-942",
        "Permissive cross-domain security policy with untrusted domains",
        "aptt.cwe.selection-mapping",
        (
            re.compile(r"\bpermissive cross[- ]domain (?:security )?policy\b", re.I),
            re.compile(r"\bcross[- ]domain policy with untrusted domains\b", re.I),
            re.compile(
                r"\b(?:csp|content security policy).*(?:untrusted domains?|wildcards?)\b", re.I
            ),
            re.compile(r"\bcrossdomain\.xml\b", re.I),
            re.compile(r"\bclientaccesspolicy\.xml\b", re.I),
        ),
        (
            "the cross-domain policy mechanism and its intended trust boundary",
            "the exact domains, wildcard rules, and browser-client capabilities allowed",
            "evidence that an untrusted domain is included in the effective policy",
        ),
        "Inspect the effective CSP or cross-domain policy and identify untrusted "
        "origins explicitly admitted by it; do not infer this weakness from CORS "
        "headers alone.",
    ),

    _Rule(
        "CWE-502",
        "Deserialization of Untrusted Data",
        "aptt.cwe.selection-mapping",
        (
            re.compile(r"\bunsafe deserialization of untrusted data\b", re.I),
            re.compile(r"\buntrusted (?:java native )?deserialization\b", re.I),
            re.compile(r"\bpickle\.loads? on untrusted input\b", re.I),
            re.compile(r"\bdeserialize(?:s|d|r)? attacker[- ]controlled data\b", re.I),
        ),
        (
            "the serialized input source and the deserialization call path",
            "the concrete serializer, accepted object types, and reachable gadget or callback "
            "behavior",
            "a controlled inert payload demonstrating unsafe object construction "
            "without side effects",
        ),
        "Trace attacker-controlled bytes to the deserializer and identify the concrete "
        "format and object-construction behavior. Use inert test objects; a parser accepting "
        "serialized data does not by itself prove code execution.",
    ),
    _Rule(
        "CWE-327",
        "Use of a Broken or Risky Cryptographic Algorithm",
        "aptt.cwe.selection-mapping",
        (
            re.compile(r"\bwep encryption enabled\b", re.I),
            re.compile(r"\b(?:ssl|tls) (?:1\.0|1\.1|sslv3) enabled\b", re.I),
            re.compile(r"\b(?:rc4|des|3des) cipher(?: suite)? enabled\b", re.I),
            re.compile(r"\bwpa(?:2)? with tkip\b", re.I),
            re.compile(r"\bbluetooth uses legacy pairing encryption\b", re.I),
        ),
        (
            "the negotiated protocol and cipher for the affected connection or radio link",
            "the compatibility and downgrade conditions that make the weak algorithm reachable",
            "a controlled handshake or configuration capture proving the weak algorithm "
            "is actually negotiated",
        ),
        "Verify negotiated—not merely configured—algorithms on the relevant endpoint or "
        "wireless link. Account for protocol fallback and client compatibility; do not "
        "treat an unused legacy option as an exploitable condition.",
    ),
    _Rule(
        "CWE-326",
        "Inadequate Encryption Strength",
        "aptt.cwe.selection-mapping",
        (
            re.compile(
                r"\b(?:rsa|dh|dsa) key (?:length|size) (?:is )?(?:below|less than)\s*\d+",
                re.I,
            ),
            re.compile(r"\bweak (?:wireless )?encryption key length\b", re.I),
            re.compile(
                r"\binsufficient key length for (?:the )?(?:tls|ssh|vpn|wireless) connection\b",
                re.I,
            ),
        ),
        (
            "the cryptographic key type, effective bit length, and affected use",
            "the security strength required by the applicable protocol and threat model",
            "measured key parameters from the live configuration or handshake",
        ),
        "Record the actual key parameters and compare them with current protocol guidance; "
        "distinguish a deprecated recommendation from a practically weak deployed key.",
    ),
    _Rule(
        "CWE-295",
        "Improper Certificate Validation",
        "aptt.cwe.selection-mapping",
        (
            re.compile(r"\bcertificate validation (?:is )?disabled\b", re.I),
            re.compile(r"\b(?:tls|ssl) certificate verification disabled\b", re.I),
            re.compile(r"\baccept(?:s|ing)? (?:all|any) (?:tls )?certificates\b", re.I),
            re.compile(r"\bhostname verification (?:is )?disabled\b", re.I),
        ),
        (
            "the client or service performing the TLS connection",
            "the certificate-chain and hostname-validation behavior on the actual connection path",
            "a controlled invalid or mismatched certificate test showing the connection "
            "is accepted",
        ),
        "Trace the affected connection path and verify chain and hostname checks with "
        "a controlled test certificate; a self-signed certificate in a test environment "
        "alone does not establish missing validation.",
    ),
    _Rule(
        "CWE-319",
        "Cleartext Transmission of Sensitive Information",
        "aptt.cwe.selection-mapping",
        (
            re.compile(r"\bcredentials? transmitted in clear(?:text)?\b", re.I),
            re.compile(r"\bpassword transmitted over http\b", re.I),
            re.compile(r"\bcleartext (?:http|ftp|telnet|ldap) authentication\b", re.I),
            re.compile(r"\bsensitive data sent over unencrypted (?:http|protocol|channel)\b", re.I),
            re.compile(r"\b(?:unencrypted|cleartext) database connection\b", re.I),
            re.compile(r"\bdatabase traffic transmitted without (?:tls|ssl|encryption)\b", re.I),
            re.compile(r"\bdatabase connection without tls\b", re.I),
        ),
        (
            "the sensitive data type and the client/server communication path",
            "whether transport encryption is absent on the complete path, including proxies",
            "a controlled capture showing sensitive data exposed on an untrusted network segment",
        ),
        "Use synthetic credentials and inspect only an authorized test segment; account "
        "for TLS termination and protected downstream links before classifying exposure.",
    ),
    _Rule(
        "CWE-521",
        "Weak Password Requirements",
        "aptt.cwe.selection-mapping",
        (
            re.compile(r"\bweak password (?:policy|requirements?)\b", re.I),
            re.compile(r"\bpassword (?:minimum )?length (?:is )?(?:less than|below)\s*\d+", re.I),
            re.compile(r"\bpassword complexity (?:is )?not enforced\b", re.I),
            re.compile(r"\bno password (?:length|complexity) requirements?\b", re.I),
        ),
        (
            "the effective password policy for the affected authentication realm",
            "the actual registration, password-change, and federation enforcement paths",
            "policy evidence or a controlled test account demonstrating weak values are accepted",
        ),
        "Inspect effective identity-provider and application policies, including "
        "federated paths; do not infer weak password requirements from one test account.",
    ),
    _Rule(
        "CWE-926",
        "Improper Export of Android Application Components",
        "aptt.cwe.selection-mapping",
        (
            re.compile(r"\bexported android (?:activity|service|receiver|provider)\b", re.I),
            re.compile(r"\bexported component without (?:a )?permission\b", re.I),
            re.compile(r"\bandroid:exported\s*=\s*true\b", re.I),
        ),
        (
            "the exported component type, intent filters, and effective manifest "
            "after build merging",
            "the component's permission and caller-identity enforcement",
            "a controlled cross-application invocation showing an unintended operation "
            "or data exposure",
        ),
        "Inspect the merged manifest and component implementation, then test invocation "
        "from a separate unprivileged application; exported=true is not automatically "
        "a vulnerability.",
    ),
    _Rule(
        "CWE-939",
        "Improper Authorization in Handler for Custom URL Scheme",
        "aptt.cwe.selection-mapping",
        (
            re.compile(r"\bcustom url scheme handler without authorization\b", re.I),
            re.compile(r"\bdeep link (?:handler )?(?:bypasses|lacks) authorization\b", re.I),
            re.compile(r"\bunauthorized (?:deep link|universal link) action\b", re.I),
        ),
        (
            "the registered scheme or deep-link route and the action it invokes",
            "authentication and authorization checks performed by the destination handler",
            "a controlled invocation by an unauthorized principal proving access to "
            "a protected action",
        ),
        "Trace the link through routing, authentication, and the final action handler; "
        "a reachable deep link or unverified parameter alone is not proof of an "
        "authorization flaw.",
    ),
    _Rule(
        "CWE-428",
        "Unquoted Search Path or Element",
        "aptt.cwe.selection-mapping",
        (
            re.compile(r"\bunquoted (?:windows )?service path\b", re.I),
            re.compile(r"\bunquoted executable path in (?:a )?windows service\b", re.I),
            re.compile(r"\bservice executable path contains spaces and is unquoted\b", re.I),
        ),
        (
            "the exact service image path and executable resolution order",
            "write permissions on each directory considered before the intended executable",
            "a controlled demonstration that an unprivileged principal can place an "
            "executable in a searched location",
        ),
        "Inspect the complete service image path and directory ACLs. Confirm that an "
        "unprivileged principal can write to a location searched before the intended "
        "binary; an unquoted path without a writable candidate directory is not sufficient.",
    ),
    _Rule(
        "CWE-269",
        "Improper Privilege Management",
        "aptt.cwe.selection-mapping",
        (
            re.compile(r"\bclusterrolebinding\b", re.I),
            re.compile(r"\bcluster[- ]admin (?:role )?binding\b", re.I),
            re.compile(r"\b(?:wildcard|\*) (?:verbs?|resources?|permissions?)\b", re.I),
            re.compile(r"\ball verbs and resources\b", re.I),
            re.compile(r"\boverly permissive (?:iam|rbac) (?:role|policy)\b", re.I),
            re.compile(r"\bunconstrained kerberos delegation\b", re.I),
            re.compile(r"\bdcsync (?:rights|permissions?)\b", re.I),
            re.compile(
                r"\bgenericall (?:permission|right|access) on (?:the )?(?:domain|domain object)\b",
                re.I,
            ),
            re.compile(r"\bmember of (?:the )?domain admins group\b", re.I),
        ),
        (
            "the effective principal and complete role/policy binding chain",
            "the exact actions and resources granted by the effective permissions",
            "the expected privilege baseline and evidence that the grant exceeds it",
        ),
        "Resolve the principal's effective permissions across inherited and direct "
        "bindings, then compare actions/resources with the intended role. A role name "
        "or wildcard indicator alone does not prove reachable privilege or impact.",
    ),
    _Rule(
        "CWE-250",
        "Execution with Unnecessary Privileges",
        "aptt.cwe.selection-mapping",
        (
            re.compile(r"\bprivileged container (?:enabled|configured|detected)\b", re.I),
            re.compile(r"\bcontainer (?:is )?running as root\b", re.I),
            re.compile(r"\ballowPrivilegeEscalation\s*[:=]\s*true\b", re.I),
            re.compile(r"\bcontainer (?:has|is granted) CAP_SYS_ADMIN\b", re.I),
        ),
        (
            "the effective runtime security context and container/workload identity",
            "the privileges required by the workload's documented function",
            "evidence that the excess privilege is reachable and materially increases impact",
        ),
        "Inspect the effective pod/container security context, inherited capabilities, "
        "user identity, and runtime overrides. Compare them with the workload's actual "
        "requirements; root or privileged mode is a candidate indicator, not proof of "
        "a reachable host compromise.",
    ),
    _Rule(
        "CWE-732",
        "Incorrect Permission Assignment for Critical Resource",
        "aptt.cwe.selection-mapping",
        (
            re.compile(r"\bpublicly writable (?:cloud )?(?:storage )?bucket\b", re.I),
            re.compile(r"\bworld[- ]writable (?:cloud )?storage\b", re.I),
            re.compile(r"\banonymous write access to (?:the )?(?:bucket|object storage)\b", re.I),
            re.compile(r"\bpublic write access to (?:the )?(?:bucket|object storage)\b", re.I),
            re.compile(r"\bpublicly readable (?:cloud )?(?:storage )?bucket\b", re.I),
            re.compile(r"\banonymous read access to (?:the )?(?:bucket|object storage)\b", re.I),
            re.compile(r"\bpublic read access to (?:the )?(?:bucket|object storage)\b", re.I),
            re.compile(r"\bbucket allows unauthenticated read access\b", re.I),
        ),
        (
            "the affected storage resource and its intended access classification",
            "the effective anonymous/public permissions after policy inheritance",
            "a controlled read/write test or policy evidence proving unauthorized access",
        ),
        "Inspect the effective resource policy and inherited identity grants. Confirm "
        "the intended audience before classifying public access as a weakness; use a "
        "disposable object for any controlled write validation.",
    ),


)

_EXPLICIT_CWE_REFS = {
    "CWE-22": "aptt.vuln.path-traversal",
    "CWE-78": "aptt.cwe.selection-mapping",
    "CWE-1336": "aptt.vuln.ssti",
    "CWE-611": "aptt.vuln.xxe",
    "CWE-434": "aptt.vuln.file-upload",
    "CWE-601": "aptt.cwe.selection-mapping",
    "CWE-384": "aptt.vuln.session-management",
    "CWE-613": "aptt.vuln.session-management",
    "CWE-200": "aptt.cwe.selection-mapping",
    "CWE-209": "aptt.cwe.selection-mapping",
    "CWE-306": "aptt.vuln.authentication",
    "CWE-798": "aptt.vuln.authentication",
    "CWE-256": "aptt.vuln.authentication",
    "CWE-522": "aptt.vuln.authentication",
    "CWE-942": "aptt.cwe.selection-mapping",
    "CWE-79": "aptt.vuln.xss",
    "CWE-89": "aptt.vuln.sqli",
    "CWE-287": "aptt.vuln.authentication",
    "CWE-352": "aptt.vuln.csrf",
    "CWE-639": "aptt.vuln.idor-bola",
    "CWE-918": "aptt.vuln.ssrf",
    "CWE-284": "aptt.vuln.authorization",
    "CWE-862": "aptt.vuln.authorization",
    "CWE-863": "aptt.vuln.authorization",
}


def extract_cwe_list_version(finding: Finding) -> str | None:
    """Return a scanner-declared CWE List version without guessing its provenance."""
    raw = finding.raw if isinstance(finding.raw, dict) else {}
    candidates = (
        raw.get("cwe_list_version"),
        raw.get("cwe_version"),
        raw.get("cweVersion"),
    )
    for candidate in candidates:
        if isinstance(candidate, str):
            value = candidate.strip()
            if _CWE_VERSION_RE.fullmatch(value):
                return value
    return None


def normalize_cwe_id(value: str) -> str | None:
    """Normalize a single CWE identifier without accepting arbitrary text."""
    match = _CWE_ID_RE.fullmatch(value.strip())
    return f"CWE-{int(match.group(1))}" if match else None


def references_for_cwe_ids(values: Sequence[str]) -> list[str]:
    """Return curated KB references for explicit CWE identifiers."""
    identifiers = sorted(
        {
            item
            for value in values
            if (item := normalize_cwe_id(value)) is not None
        }
    )
    if not identifiers:
        return []
    references = ["aptt.cwe.selection-mapping"]
    references.extend(
        _EXPLICIT_CWE_REFS[item]
        for item in identifiers
        if item in _EXPLICIT_CWE_REFS
    )
    return list(dict.fromkeys(references))


def extract_component_context(finding: Finding) -> list[dict[str, object]]:
    """Extract only explicit component identity fields carried by scanner evidence."""
    raw = finding.raw if isinstance(finding.raw, dict) else {}
    nested = raw.get("component")
    source = dict(nested) if isinstance(nested, dict) else {}
    source.update(raw)

    aliases = {
        "name": ("package", "package_name", "PkgName", "component_name", "artifact_name"),
        "version": ("installed_version", "component_version", "version"),
        "ecosystem": ("ecosystem", "package_type", "artifact_type", "language"),
        "package_url": ("purl", "package_url"),
        "cpe": ("cpe", "cpe23Uri", "cpe23_uri"),
        "location": ("location", "file_path", "path", "target"),
    }
    context: dict[str, object] = {}
    source_fields: list[str] = []
    for field, keys in aliases.items():
        for key in keys:
            value = source.get(key)
            if isinstance(value, str) and value.strip():
                context[field] = value.strip()[:2048]
                source_fields.append(key)
                break

    package_url = context.get("package_url")
    if isinstance(package_url, str) and package_url.startswith("pkg:"):
        match = re.match(
            r"^pkg:([^/]+)/(?:(?:[^/]+)/)?([^@?#]+)(?:@([^?]+))?",
            package_url,
        )
        if match:
            context.setdefault("ecosystem", match.group(1))
            context.setdefault("name", match.group(2))
            if match.group(3):
                context.setdefault("version", match.group(3))
            source_fields.append("purl")
    if finding.matched_at and "location" not in context:
        context["location"] = finding.matched_at[:2048]
        source_fields.append("matched_at")
    if not context:
        return []
    context["source_fields"] = list(dict.fromkeys(source_fields))[:20]
    return [context]


_CWE_DOMAIN_OVERRIDES = {
    "CWE-295": "network",
    "CWE-319": "network",
    "CWE-326": "network",
    "CWE-327": "network",
    "CWE-428": "linux_windows",
    "CWE-502": "source_code",
    "CWE-250": "containers",
    "CWE-521": "identity_ad",
    "CWE-732": "cloud",
    "CWE-926": "mobile",
    "CWE-939": "mobile",
}


def classify_cwe_domain(cwe_id: str, source: str = "") -> str:
    """Assign a coarse assessment domain from the weakness and evidence source."""
    source_key = source.casefold().replace("-", "_")
    if any(token in source_key for token in ("wifi", "wireless", "bluetooth", "wlan")):
        return "wireless"
    if any(token in source_key for token in ("kubernetes", "container", "docker", "k8s")):
        return "containers"
    if any(token in source_key for token in ("firmware", "iot", "embedded")):
        return "iot_firmware"
    if any(
        token in source_key
        for token in ("router", "firewall", "switch", "appliance", "network_device")
    ):
        return "network_appliance"
    if any(token in source_key for token in ("active_directory", "ldap", "kerberos", "ad_")):
        return "identity_ad"
    if any(token in source_key for token in ("android", "ios", "mobile", "manifest")):
        return "mobile"
    if any(token in source_key for token in ("database", "sql", "postgres", "mysql")):
        return "database"
    if any(token in source_key for token in ("sast", "source", "semgrep", "codeql")):
        return "source_code"
    if any(token in source_key for token in ("network", "nmap", "tls", "ssh", "snmp")):
        return "network"
    if any(token in source_key for token in ("cloud", "aws", "azure", "gcp")):
        return "cloud"
    if any(token in source_key for token in ("windows", "linux", "endpoint", "osquery")):
        return "linux_windows"
    if any(token in source_key for token in ("web", "burp", "zap", "nuclei", "http", "api")):
        return "web_api"
    return _CWE_DOMAIN_OVERRIDES.get(cwe_id, "general")


def alternative_explanations_for_domain(domain: str) -> list[str]:
    """Return review prompts that prevent a text indicator being treated as proof."""
    explanations = {
        "web_api": [
            "The scanner wording may describe an informational behavior or a mitigated route.",
            "A reverse proxy, gateway, or application middleware may enforce the missing control.",
        ],
        "network": [
            "The weak protocol or setting may be configured but not negotiated on "
            "the observed path.",
            "A proxy, tunnel, or upstream terminator may provide protection not "
            "visible to the scanner.",
        ],
        "linux_windows": [
            "The observed configuration may not be active or reachable by an "
            "unprivileged principal.",
            "An ACL, service wrapper, or execution policy may prevent the suspected condition.",
        ],
        "identity_ad": [
            "The identity may be constrained by additional effective policies or tier boundaries.",
            "The observed group, delegation, or policy setting may not grant the "
            "suspected effective privilege.",
        ],
        "mobile": [
            "The component may require a permission, authenticated caller, or trusted "
            "application context.",
            "The observed manifest or link metadata may be overridden or constrained at runtime.",
        ],
        "wireless": [
            "The legacy mode may be advertised but disabled for the active connection.",
            "Client negotiation and deployment policy may prevent use of the weak mode.",
        ],
        "cloud": [
            "Organization-level controls, inherited policy, or resource conditions "
            "may deny the apparent access.",
            "The resource may be intentionally public or contain no sensitive/critical data.",
        ],
        "containers": [
            "Admission policy, runtime identity, or namespace boundaries may "
            "constrain the observed permission.",
            "The manifest or inventory may not reflect the effective deployed workload state.",
        ],
        "database": [
            "Database grants, network controls, or proxy policy may constrain the apparent access.",
            "The observed setting may apply only to a test role or non-production instance.",
        ],
        "source_code": [
            "The flagged code path may be unreachable or may validate/transform input "
            "before the sensitive operation.",
            "A safe wrapper, allowlist, or runtime constraint may neutralize the "
            "suspected behavior.",
        ],
        "network_appliance": [
            "The management plane may be isolated or reachable only from a trusted segment.",
            "An upstream ACL, control plane policy, or compensating gateway may restrict access.",
        ],
        "iot_firmware": [
            "The affected interface may be disabled, isolated, or inaccessible in "
            "the deployed configuration.",
            "A management gateway or compensating control may prevent the observed "
            "default behavior.",
        ],
        "general": [
            "The indicator may be informational, stale, or unrelated to the affected "
            "execution path.",
            "An unobserved compensating control or environmental precondition may "
            "prevent the suspected weakness.",
        ],
    }
    return list(explanations.get(domain, explanations["general"]))


def affected_asset_references(finding: Finding) -> list[str]:
    """Build bounded, source-grounded asset references without guessing identity."""
    values = []
    if finding.host:
        values.append(f"host:{finding.host}")
    if finding.port is not None:
        values.append(f"port:{finding.port}/{finding.host or 'unknown-host'}")
    if finding.matched_at:
        values.append(f"location:{finding.matched_at[:2048]}")
    return list(dict.fromkeys(values))[:100]


def _finding_provenance_fingerprint(finding: Finding) -> str:
    """Identify a finding without copying its potentially sensitive text to provenance."""
    material = "\0".join((
        finding.source,
        finding.title,
        finding.description or "",
        finding.template_id or "",
        finding.matcher_name or "",
        "\x1f".join(sorted(finding.tags)),
        finding.host or "",
        str(finding.port) if finding.port is not None else "",
        finding.matched_at or "",
    ))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:20]

_STRUCTURED_EVIDENCE_PATTERNS: dict[str, tuple[re.Pattern[str], ...]] = {
    "CWE-295": (
        re.compile(
            r"\b(?:certificatevalidationenabled|tlsverificationenabled|"
            r"hostnameverificationenabled)\s*[:=]\s*(?:false|0|disabled)\b",
            re.I,
        ),
    ),
    "CWE-319": (
        re.compile(
            r"\b(?:databasetlsenabled|databasesslenabled|dbtlsenabled|dbsslenabled)"
            r"\s*[:=]\s*(?:false|0|disabled)\b",
            re.I,
        ),
    ),
    "CWE-327": (
        re.compile(
            r"\b(?:wirelesssecurity|wifisecurity|wificipher|wpacipher)"
            r"\s*[:=]\s*(?:wep|tkip|rc4|des)\b",
            re.I,
        ),
    ),
    "CWE-250": (
        re.compile(
            r"\b(?:containerprivileged|privilegedcontainer|"
            r"securitycontext\.privileged|podsecuritycontext\.privileged|"
            r"allowprivilegeescalation)\s*[:=]\s*(?:true|1)\b",
            re.I,
        ),
    ),
    "CWE-732": (
        re.compile(
            r"\b(?:publicaccess|publiclyaccessible|anonymousaccess|allowpublicaccess)"
            r"\s*[:=]\s*(?:true|1|public-read(?:-write)?)\b",
            re.I,
        ),
    ),
    "CWE-798": (
        re.compile(
            r"\b(?:defaultcredentials|usesdefaultcredentials|factorycredentialsenabled)"
            r"\s*[:=]\s*(?:true|1)\b",
            re.I,
        ),
    ),
    "CWE-926": (
        re.compile(
            r"\b(?:androidexported|exportedcomponent)\s*[:=]\s*(?:true|1)\b",
            re.I,
        ),
    ),
    "CWE-306": (
        re.compile(
            r"\b(?:management[.]?authenticationrequired|"
            r"apiauthenticationrequired)\s*[:=]\s*(?:false|0|disabled)\b",
            re.I,
        ),
    ),
    "CWE-269": (
        re.compile(
            r"\b(?:iamwildcardpermissions|wildcardrbacpermissions|"
            r"clusteradminbinding)\s*[:=]\s*(?:true|1)\b",
            re.I,
        ),
    ),
    "CWE-428": (
        re.compile(r"\bunquotedservicepath\s*[:=]\s*(?:true|1)\b", re.I),
    ),
    "CWE-521": (
        re.compile(
            r"\bweakpasswordpolicy\s*[:=]\s*(?:true|1)\b|"
            r"\bpasswordcomplexityenforced\s*[:=]\s*(?:false|0)\b",
            re.I,
        ),
    ),
    "CWE-502": (
        re.compile(r"\buntrusteddeserialization\s*[:=]\s*(?:true|1)\b", re.I),
    ),
    "CWE-89": (
        re.compile(r"\buntrustedinputinsqlquery\s*[:=]\s*(?:true|1)\b", re.I),
    ),
    "CWE-639": (
        re.compile(
            r"\bobjectlevelauthorizationenforced\s*[:=]\s*(?:false|0)\b",
            re.I,
        ),
    ),
    "CWE-862": (
        re.compile(
            r"\bprotectedresourceauthorizationrequired\s*[:=]\s*(?:false|0)\b",
            re.I,
        ),
    ),
    "CWE-326": (
        re.compile(r"\bweakkeylength\s*[:=]\s*(?:true|1)\b", re.I),
    ),
}


def _structured_evidence_fields(raw: dict[str, object]) -> dict[str, str]:
    """Extract bounded, allowlisted scalar metadata without copying secret values."""
    raw = extract_structured_security_metadata(raw)
    extracted: dict[str, str] = {}
    visited = 0

    def visit(value: object, prefix: str, depth: int) -> None:
        nonlocal visited
        if depth > 5 or visited >= 128:
            return
        if isinstance(value, dict):
            for key, child in list(value.items())[:64]:
                if visited >= 128:
                    break
                visited += 1
                key_text = str(key)[:96]
                normalized_key = re.sub(r"[^a-z0-9]", "", key_text.casefold())
                path = f"{prefix}.{key_text}" if prefix else key_text
                if normalized_key:
                    if isinstance(child, bool):
                        scalar = str(child).lower()
                    elif isinstance(child, (str, int, float)):
                        scalar = str(child).strip()[:64].casefold()
                    else:
                        scalar = ""
                    if scalar:
                        normalized_path = re.sub(r"[^a-z0-9.]", "", path.casefold())
                        extracted[f"raw.{path}"] = f"{normalized_path}={scalar}"
                if isinstance(child, (dict, list)):
                    visit(child, path, depth + 1)
        elif isinstance(value, list):
            for index, child in enumerate(value[:32]):
                if isinstance(child, (dict, list)):
                    visit(child, f"{prefix}[{index}]", depth + 1)

    visit(raw, "", 0)
    return extracted


def _classify_finding_cwe_domain(
    cwe_id: str, source: str, matched_fields: Sequence[str]
) -> str:
    """Prefer explicit structured asset context over a generic scanner name."""
    field_path = " ".join(matched_fields).casefold()
    field_domains = (
        (("wifi", "wireless", "bluetooth", "wlan"), "wireless"),
        (("kubernetes", "container", "pod", "workload", "clusteradmin"), "containers"),
        (("iam", "kerberos", "active_directory", "domain_admin"), "identity_ad"),
        (("android", "mobile"), "mobile"),
        (("database", "databasetls", "dbtls"), "database"),
        (("firmware", "iot", "embedded"), "iot_firmware"),
        (("windows", "unquotedservicepath"), "linux_windows"),
        (("deserialization",), "source_code"),
        (("sqlquery", "objectlevelauthorization", "authorization"), "web_api"),
        (("keylength",), "network"),
        (("appliance", "router", "firewall", "switch", "management"), "network_appliance"),
        (("certificate", "tls", "ssl"), "network"),
        (("source", "repository", "dependency", "package"), "source_code"),
        (("web", "api", "endpoint"), "web_api"),
    )
    for tokens, domain in field_domains:
        if any(token in field_path for token in tokens):
            return domain
    if "nuclei" in source.casefold() and cwe_id in _CWE_DOMAIN_OVERRIDES:
        return _CWE_DOMAIN_OVERRIDES[cwe_id]
    return classify_cwe_domain(cwe_id, source)


def infer_cwe_hypotheses(findings: Sequence[Finding]) -> list[CweHypothesis]:
    """Infer unconfirmed CWE candidates while retaining per-finding provenance."""
    candidates: dict[str, dict[str, object]] = {}
    for finding in findings:
        fields = {
            "title": finding.title,
            "description": finding.description or "",
            "template_id": finding.template_id or "",
            "matcher_name": finding.matcher_name or "",
            "tags": " ".join(finding.tags),
            **_structured_evidence_fields(finding.raw),
        }
        for rule in _RULES:
            patterns = rule.patterns + _STRUCTURED_EVIDENCE_PATTERNS.get(
                rule.cwe_id, ()
            )
            matched_fields = tuple(
                name for name, value in fields.items()
                if value and any(pattern.search(value) for pattern in patterns)
            )
            if not matched_fields and rule.cwe_id == "CWE-639":
                access_chains = finding.raw.get("drf_object_access_chain", [])
                if isinstance(access_chains, list) and any(
                    isinstance(chain, dict)
                    and chain.get("resolution") == "static_context_linked"
                    and bool(chain.get("object_lookup_methods"))
                    and bool(chain.get("matched_route_parameters"))
                    and isinstance(chain.get("coverage_gaps"), list)
                    and "no_local_principal_to_owner_relation_detected"
                    in chain["coverage_gaps"]
                    for chain in access_chains
                ):
                    matched_fields = ("drf_object_access_chain",)
            if not matched_fields:
                continue
            finding_domain = _classify_finding_cwe_domain(
                rule.cwe_id, finding.source, matched_fields
            )
            entry = candidates.setdefault(
                rule.cwe_id,
                {
                    "rule": rule,
                    "provenance": [],
                    "domains": {finding_domain},
                },
            )
            provenance = entry["provenance"]
            domains = entry["domains"]
            assert isinstance(provenance, list)
            assert isinstance(domains, set)
            domains.add(finding_domain)
            details = [f"source={finding.source}"]
            if finding.finding_id:
                details.append(f"finding_id={finding.finding_id}")
            else:
                details.append(
                    f"finding_fingerprint={_finding_provenance_fingerprint(finding)}"
                )
            if finding.host:
                details.append(f"asset={finding.host}")
            if finding.port is not None:
                details.append(f"port={finding.port}")
            if finding.matched_at:
                details.append(f"location={finding.matched_at}")
            if "drf_object_access_chain" in matched_fields:
                for chain in finding.raw.get("drf_object_access_chain", []):
                    if not isinstance(chain, dict):
                        continue
                    coverage_gaps = chain.get("coverage_gaps")
                    if (
                        chain.get("resolution") != "static_context_linked"
                        or not isinstance(coverage_gaps, list)
                        or "no_local_principal_to_owner_relation_detected"
                        not in coverage_gaps
                    ):
                        continue
                    details.append(f"drf_method={chain.get('method', 'unknown')}")
                    route_parameters = chain.get("matched_route_parameters", [])
                    if not isinstance(route_parameters, list):
                        route_parameters = []
                    details.append(
                        "drf_route_parameters="
                        + ",".join(
                            str(item) for item in route_parameters
                            if isinstance(item, str)
                        )
                    )
            details.append(f"matched_field={','.join(matched_fields)}")
            reference = "; ".join(details)
            if reference not in provenance:
                provenance.append(reference)

    hypotheses: list[CweHypothesis] = []
    for cwe_id in sorted(candidates):
        entry = candidates[cwe_id]
        rule = entry["rule"]
        provenance = entry["provenance"]
        domains = entry["domains"]
        assert isinstance(rule, _Rule)
        assert isinstance(provenance, list)
        assert isinstance(domains, set)
        # Aggregated evidence can span unrelated assessment domains. A single
        # domain is safe to retain; mixed-domain evidence must stay unclassified.
        domain = next(iter(domains)) if len(domains) == 1 else "general"
        hypotheses.append(
            CweHypothesis(
                rule.cwe_id, rule.label, rule.kb_ref, rule.missing, rule.guidance,
                confidence="low", evidence_provenance=tuple(sorted(provenance)),
                domain=domain,
                preconditions=(
                    "The finding must refer to the active component and execution path.",
                    "The required attacker capability and environmental prerequisites "
                    "must be established.",
                ),
                alternative_explanations=tuple(
                    alternative_explanations_for_domain(domain)
                ),
            )
        )
    return hypotheses


def references_for_hypotheses(
    hypotheses: Sequence[CweHypothesis],
) -> list[str]:
    references = ["aptt.cwe.selection-mapping"] if hypotheses else []
    references.extend(item.knowledge_base_ref for item in hypotheses)
    return list(dict.fromkeys(references))


def validation_guidance_for_cwe_ids(values: Sequence[str]) -> list[str]:
    """Return focused guidance for explicit CWE IDs when a curated rule exists."""
    identifiers = {
        item for value in values
        if (item := normalize_cwe_id(value)) is not None
    }
    guidance_by_id = {rule.cwe_id: rule.guidance for rule in _RULES}
    return list(dict.fromkeys(
        guidance_by_id[item] for item in sorted(identifiers) if item in guidance_by_id
    ))


def cwe_template_profiles(values: Sequence[str]) -> list[dict[str, object]]:
    """Build a generation profile for every supplied CWE, including uncatalogued IDs.

    Curated records reuse the same reviewed CWE intelligence rules as the Planner.
    Unknown but syntactically valid CWE identifiers still receive an editable
    generic template profile rather than being dropped from generation.
    """
    identifiers = sorted(
        {
            item for value in values
            if (item := normalize_cwe_id(str(value))) is not None
        },
        key=lambda item: int(item.split("-", 1)[1]),
    )
    rules = {rule.cwe_id: rule for rule in _RULES}
    profiles: list[dict[str, object]] = []
    for identifier in identifiers:
        rule = rules.get(identifier)
        profiles.append({
            "cwe_id": identifier,
            "template_id": identifier.lower().replace("-", "_"),
            "label": rule.label if rule else f"{identifier} weakness",
            "knowledge_base_ref": rule.kb_ref if rule else None,
            "domain": classify_cwe_domain(identifier),
            "catalog_status": "curated" if rule else "generic",
            "validation_guidance": (
                rule.guidance if rule else
                "Use the authoritative CWE definition and supplied target evidence "
                "to define a reproducible positive and negative test."
            ),
            "required_evidence": (
                list(rule.missing) if rule else [
                    "Attach the authoritative CWE definition and affected component.",
                    "Record the exact product, version, platform and prerequisites.",
                    "Define a repeatable test with positive, negative and inconclusive outcomes.",
                ]
            ),
        })
    return profiles


@dataclass(frozen=True, slots=True)
class CweEvidenceCorrelation:
    """Same-CWE observations grouped by an exact normalized asset context."""

    cwe_id: str
    asset_key: str
    finding_ids: tuple[str, ...]
    sources: tuple[str, ...]
    independent_source_count: int
    independently_corroborated: bool


def _canonical_finding_asset_key(finding: Finding) -> str | None:
    """Return a conservative host/port/path key; never correlate hostless evidence."""
    from urllib.parse import urlsplit

    host = (finding.host or "").strip().lower().rstrip(".")
    port = finding.port
    path = ""
    if finding.matched_at:
        value = finding.matched_at.strip()
        candidate = value if "://" in value else f"//{value}"
        try:
            parsed = urlsplit(candidate)
            if parsed.hostname:
                host = parsed.hostname.lower().rstrip(".")
                port = parsed.port or port
                path = parsed.path.rstrip("/")
        except ValueError:
            return None
    if not host:
        return None
    try:
        import ipaddress

        host = ipaddress.ip_address(host).compressed
    except ValueError:
        pass
    return f"{host}:{port or 0}{path}"


def _independent_source_family(source: str) -> str:
    """Collapse parser/format aliases so one scanner cannot count as two sources."""
    normalized = re.sub(r"[^a-z0-9]+", "_", source.casefold()).strip("_")
    aliases = (
        # Collapse native tool names and their common export/parser suffixes.
        # Otherwise one scanner imported twice (for example JSON and SARIF)
        # could be mistaken for independent corroboration.
        (("nmap",), "nmap"),
        (("masscan",), "masscan"),
        (("nuclei",), "nuclei"),
        (("subfinder",), "subfinder"),
        (("httpx",), "httpx"),
        (("dnsx",), "dnsx"),
        (("burp",), "burp"),
        (("zap", "owasp_zap"), "zap"),
        (("nessus",), "nessus"),
        (("openvas", "greenbone"), "openvas"),
        (("qualys",), "qualys"),
        (("acunetix",), "acunetix"),
        (("semgrep",), "semgrep"),
        (("codeql",), "codeql"),
        (("bandit",), "bandit"),
        (("trivy",), "trivy"),
        (("grype",), "grype"),
        (("osv", "osv_scanner"), "osv_scanner"),
        (("checkov",), "checkov"),
        (("prowler",), "prowler"),
        (("kubescape",), "kubescape"),
        (("kube_bench",), "kube_bench"),
        (("kube", "kubernetes"), "kubernetes"),
        (("osquery",), "osquery"),
        (("lynis",), "lynis"),
        (("wireshark", "tshark"), "wireshark"),
        (("aircrack",), "aircrack"),
        (("bettercap",), "bettercap"),
        (("mob_sf", "mobsf"), "mobsf"),
        (("jadx",), "jadx"),
        (("apktool",), "apktool"),
    )
    for tokens, family in aliases:
        if any(token in normalized for token in tokens):
            return family
    return normalized


def correlate_cwe_evidence(
    findings: Sequence[Finding],
) -> list[CweEvidenceCorrelation]:
    """Correlate same-CWE observations only when exact asset context is shared.

    This is evidence organization, not vulnerability confirmation. Repeated output
    from one scanner family counts as one source regardless of parser format.
    """
    grouped: dict[tuple[str, str], dict[str, set[str]]] = {}
    for finding in findings:
        asset_key = _canonical_finding_asset_key(finding)
        if asset_key is None:
            continue
        source_family = _independent_source_family(finding.source)
        for hypothesis in infer_cwe_hypotheses([finding]):
            key = (hypothesis.cwe_id, asset_key)
            entry = grouped.setdefault(key, {"finding_ids": set(), "sources": set()})
            if finding.finding_id:
                entry["finding_ids"].add(finding.finding_id)
            else:
                entry["finding_ids"].add(
                    f"fingerprint:{_finding_provenance_fingerprint(finding)}"
                )
            entry["sources"].add(source_family)

    results = []
    for (cwe_id, asset_key), entry in sorted(grouped.items()):
        sources = tuple(sorted(entry["sources"]))
        results.append(
            CweEvidenceCorrelation(
                cwe_id=cwe_id,
                asset_key=asset_key,
                finding_ids=tuple(sorted(entry["finding_ids"])),
                sources=sources,
                independent_source_count=len(sources),
                independently_corroborated=len(sources) >= 2,
            )
        )
    return results
