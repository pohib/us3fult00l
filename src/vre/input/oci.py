"""Strict parsing of OCI image references and immutable digests."""

from __future__ import annotations

import re
from dataclasses import dataclass

from vre.core.exceptions import ScanParseError

_TAG = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")
_REPOSITORY_PART = re.compile(r"^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$")
_REGISTRY = re.compile(r"^(?:localhost|[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)(?::([0-9]{1,5}))?$")
_DIGEST = re.compile(r"^sha256:([a-fA-F0-9]{64})$")


@dataclass(frozen=True, slots=True)
class OCIImageReference:
    """Parsed OCI/Docker reference; a tag is descriptive, digest is immutable."""

    registry: str | None
    repository: str
    tag: str | None
    digest: str | None

    @property
    def immutable(self) -> bool:
        return self.digest is not None

    @property
    def canonical_digest_reference(self) -> str | None:
        if self.digest is None:
            return None
        name = f"{self.registry}/{self.repository}" if self.registry else self.repository
        return f"{name}@{self.digest}"


def parse_oci_image_reference(value: str, *, require_digest: bool = False) -> OCIImageReference:
    """Parse an image reference without resolving mutable tags or registry aliases."""
    candidate = value.strip() if isinstance(value, str) else ""
    if not candidate or len(candidate) > 512 or any(char.isspace() for char in candidate):
        raise ScanParseError("OCI image reference must be 1 to 512 characters without whitespace.")
    if candidate.count("@") > 1:
        raise ScanParseError("OCI image reference contains multiple digest separators.")
    if "@" in candidate:
        name_and_tag, raw_digest = candidate.split("@", 1)
    else:
        name_and_tag, raw_digest = candidate, None
    digest = None
    if raw_digest is not None:
        match = _DIGEST.fullmatch(raw_digest)
        if match is None:
            raise ScanParseError(
                "OCI image digest must use sha256 followed by exactly 64 hexadecimal characters."
            )
        digest = "sha256:" + match.group(1).lower()
    if require_digest and digest is None:
        raise ScanParseError("An immutable OCI image reference requires an explicit sha256 digest.")
    last_slash = name_and_tag.rfind("/")
    colon = name_and_tag.rfind(":")
    tag = None
    if colon > last_slash:
        tag = name_and_tag[colon + 1:]
        name_and_tag = name_and_tag[:colon]
        if not _TAG.fullmatch(tag):
            raise ScanParseError("OCI image tag is invalid.")
    if not name_and_tag or name_and_tag.startswith("/") or name_and_tag.endswith("/"):
        raise ScanParseError("OCI image repository is invalid.")
    parts = name_and_tag.split("/")
    registry = None
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        registry = parts.pop(0)
        registry_match = _REGISTRY.fullmatch(registry)
        if registry_match is None or ".." in registry or registry.startswith("."):
            raise ScanParseError("OCI registry authority is invalid.")
        port = registry_match.group(1)
        if port is not None and not 1 <= int(port) <= 65535:
            raise ScanParseError("OCI registry port must be between 1 and 65535.")
    if not parts or any(not _REPOSITORY_PART.fullmatch(part) for part in parts):
        raise ScanParseError("OCI repository path must use lowercase OCI name components.")
    repository = "/".join(parts)
    if len(repository) > 255:
        raise ScanParseError("OCI repository path exceeds 255 characters.")
    return OCIImageReference(registry, repository, tag, digest)
