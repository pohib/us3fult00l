"""Conservative OSV affected-version evaluation for exact SBOM components."""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Literal
from urllib.parse import parse_qsl

from vre.core.models import ComponentAdvisory, ComponentAffectedPackage, ComponentFingerprint

Applicability = Literal["affected", "not_affected", "unknown"]
_NUMERIC_VERSION = re.compile(r"^[0-9]+(?:\.[0-9]+)*$")
_PURL_ECOSYSTEMS = {
    "pypi": "PyPI", "npm": "npm", "maven": "Maven", "cargo": "crates.io",
    "golang": "Go", "nuget": "NuGet", "gem": "RubyGems", "composer": "Packagist",
    "hex": "Hex", "pub": "Pub", "swift": "SwiftURL", "cocoapods": "CocoaPods",
    "cran": "CRAN", "hackage": "Hackage",
}
_RANGE_END_EVENTS = {"fixed", "last_affected", "limit"}



def _debian_part_compare(left: str, right: str) -> int:
    """Compare one dpkg version part using Debian's tilde and digit ordering."""
    left_index = right_index = 0
    while left_index < len(left) or right_index < len(right):
        while (
            (left_index < len(left) and not left[left_index].isdigit())
            or (right_index < len(right) and not right[right_index].isdigit())
        ):
            left_char = left[left_index] if left_index < len(left) else ""
            right_char = right[right_index] if right_index < len(right) else ""

            def order(char: str) -> int:
                if char == "~":
                    return -1
                if not char or char.isdigit():
                    return 0
                if char.isalpha():
                    return ord(char)
                return ord(char) + 256

            left_order, right_order = order(left_char), order(right_char)
            if left_order != right_order:
                return (left_order > right_order) - (left_order < right_order)
            if left_char and not left_char.isdigit():
                left_index += 1
            if right_char and not right_char.isdigit():
                right_index += 1

        while left_index < len(left) and left[left_index] == "0":
            left_index += 1
        while right_index < len(right) and right[right_index] == "0":
            right_index += 1

        left_start, right_start = left_index, right_index
        while left_index < len(left) and left[left_index].isdigit():
            left_index += 1
        while right_index < len(right) and right[right_index].isdigit():
            right_index += 1
        left_digits = left[left_start:left_index]
        right_digits = right[right_start:right_index]
        if len(left_digits) != len(right_digits):
            return (len(left_digits) > len(right_digits)) - (
                len(left_digits) < len(right_digits)
            )
        if left_digits != right_digits:
            return (left_digits > right_digits) - (left_digits < right_digits)
    return 0


def _debian_version_compare(left: str, right: str) -> int | None:
    """Compare Debian/Ubuntu package versions; reject malformed version strings."""
    allowed = re.compile(r"^[A-Za-z0-9.+:~-]+$")
    if not allowed.fullmatch(left) or not allowed.fullmatch(right):
        return None

    def split_version(value: str) -> tuple[int, str, str] | None:
        epoch = 0
        if ":" in value:
            raw_epoch, value = value.split(":", 1)
            if not raw_epoch.isdigit():
                return None
            epoch = int(raw_epoch)
        upstream, separator, revision = value.rpartition("-")
        if not separator:
            upstream, revision = value, "0"
        if not upstream or not revision:
            return None
        return epoch, upstream, revision

    left_parts, right_parts = split_version(left), split_version(right)
    if left_parts is None or right_parts is None:
        return None
    if left_parts[0] != right_parts[0]:
        return (left_parts[0] > right_parts[0]) - (left_parts[0] < right_parts[0])
    upstream_result = _debian_part_compare(left_parts[1], right_parts[1])
    if upstream_result:
        return upstream_result
    return _debian_part_compare(left_parts[2], right_parts[2])



_APK_SUFFIX_ORDER = {
    "alpha": 0,
    "beta": 1,
    "pre": 2,
    "rc": 3,
    "cvs": 5,
    "svn": 6,
    "git": 7,
    "hg": 8,
    "p": 9,
}
_APK_SUFFIX_ORDER[""] = 4


def _apk_tokens(version: str) -> list[tuple[str, str | int]] | None:
    """Parse the documented APK version grammar into comparison tokens."""
    if not version or len(version) > 256:
        return None
    index = 0
    tokens: list[tuple[str, str | int]] = []

    def take_digits() -> str | None:
        nonlocal index
        start = index
        while index < len(version) and "0" <= version[index] <= "9":
            index += 1
        value = version[start:index]
        if not value or len(value) > 19:
            return None
        return value

    initial = take_digits()
    if initial is None:
        return None
    tokens.append(("initial", int(initial)))
    previous = "initial"

    while index < len(version):
        char = version[index]
        if "a" <= char <= "z":
            if previous not in {"initial", "digit"}:
                return None
            tokens.append(("letter", ord(char)))
            index += 1
            previous = "letter"
        elif char == "." or "0" <= char <= "9":
            if char == ".":
                if previous not in {"initial", "digit"}:
                    return None
                index += 1
                kind = "digit"
            elif previous in {"initial", "digit"}:
                kind = "digit"
            elif previous == "suffix":
                kind = "suffix_number"
            else:
                return None
            digits = take_digits()
            if digits is None:
                return None
            tokens.append((kind, digits if kind == "digit" else int(digits)))
            previous = kind
        elif char == "_":
            if previous not in {"initial", "digit", "letter", "suffix", "suffix_number"}:
                return None
            index += 1
            start = index
            while index < len(version) and "a" <= version[index] <= "z":
                index += 1
            suffix = version[start:index]
            if not suffix or suffix not in _APK_SUFFIX_ORDER:
                return None
            tokens.append(("suffix", _APK_SUFFIX_ORDER[suffix]))
            previous = "suffix"
        elif char == "~":
            if previous in {"commit", "revision"}:
                return None
            index += 1
            start = index
            while index < len(version) and (
                "0" <= version[index] <= "9" or "a" <= version[index] <= "f"
            ):
                index += 1
            commit = version[start:index]
            if not commit:
                return None
            tokens.append(("commit", commit))
            previous = "commit"
        elif char == "-":
            if previous == "revision" or not version.startswith("-r", index):
                return None
            index += 2
            revision = take_digits()
            if revision is None:
                return None
            tokens.append(("revision", int(revision)))
            previous = "revision"
        else:
            return None
    return tokens


def _apk_version_compare(left: str, right: str) -> int | None:
    """Compare Alpine APK versions using apk-tools token and suffix ordering."""
    left_tokens = _apk_tokens(left)
    right_tokens = _apk_tokens(right)
    if left_tokens is None or right_tokens is None:
        return None

    for left_token, right_token in zip(left_tokens, right_tokens, strict=False):
        left_kind, left_value = left_token
        right_kind, right_value = right_token
        if left_kind != right_kind:
            break
        if left_kind == "digit":
            left_text, right_text = str(left_value), str(right_value)
            if left_text.startswith("0") or right_text.startswith("0"):
                result = (left_text > right_text) - (left_text < right_text)
            else:
                result = (int(left_text) > int(right_text)) - (
                    int(left_text) < int(right_text)
                )
        else:
            result = (left_value > right_value) - (left_value < right_value)
        if result:
            return result
    else:
        if len(left_tokens) == len(right_tokens):
            return 0
        left_kind = (
            left_tokens[len(right_tokens)][0]
            if len(left_tokens) > len(right_tokens) else "end"
        )
        right_kind = (
            right_tokens[len(left_tokens)][0]
            if len(right_tokens) > len(left_tokens)
            else "end"
        )
        left_value = (
            left_tokens[len(right_tokens)][1]
            if len(left_tokens) > len(right_tokens)
            else None
        )
        right_value = (
            right_tokens[len(left_tokens)][1]
            if len(right_tokens) > len(left_tokens)
            else None
        )
        if left_kind == "suffix" and int(left_value) < _APK_SUFFIX_ORDER[""]:
            return -1
        if right_kind == "suffix" and int(right_value) < _APK_SUFFIX_ORDER[""]:
            return 1
        token_order = {
            "initial": 0,
            "digit": 1,
            "letter": 2,
            "suffix": 3,
            "suffix_number": 4,
            "commit": 5,
            "revision": 6,
            "end": 7,
        }
        left_order = token_order[left_kind]
        right_order = token_order[right_kind]
        return -1 if left_order > right_order else 1

    # The first differing token kinds use apk-tools' reverse token ordering.
    token_order = {
        "initial": 0,
        "digit": 1,
        "letter": 2,
        "suffix": 3,
        "suffix_number": 4,
        "commit": 5,
        "revision": 6,
        "end": 7,
    }
    if left_kind == "suffix" and int(left_value) < _APK_SUFFIX_ORDER[""]:
        return -1
    if right_kind == "suffix" and int(right_value) < _APK_SUFFIX_ORDER[""]:
        return 1
    return -1 if token_order[left_kind] > token_order[right_kind] else 1



_RPM_NAMESPACE_ECOSYSTEMS = {
    "almalinux": "AlmaLinux",
    "azure-linux": "Azure Linux",
    "mageia": "Mageia",
    "openeuler": "openEuler",
        "rocky-linux": "Rocky Linux",
    "redhat": "Red Hat",
    "suse": "SUSE",
    "opensuse": "openSUSE",
}


def _rpm_label_compare(left: str, right: str) -> int | None:
    """Compare RPM version/release labels using rpmvercmp's ASCII segment rules."""
    allowed = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._+~^]{0,254}[A-Za-z0-9])?$")
    if not allowed.fullmatch(left) or not allowed.fullmatch(right):
        return None

    # Mirror rpmvercmp's handling of separators, tilde and caret. Tokenize
    # operators separately so their ordering is not lost with ordinary separators.
    def tokens(value: str) -> list[tuple[str, str]]:
        result: list[tuple[str, str]] = []
        index = 0
        while index < len(value):
            char = value[index]
            if char in "~^":
                result.append((char, char))
                index += 1
                continue
            if not char.isascii() or not char.isalnum():
                index += 1
                continue
            numeric = char.isdigit()
            end = index + 1
            while end < len(value) and value[end].isascii() and (
                value[end].isdigit() if numeric else value[end].isalpha()
            ):
                end += 1
            result.append(("num" if numeric else "alpha", value[index:end]))
            index = end
        return result

    left_tokens, right_tokens = tokens(left), tokens(right)
    i = j = 0
    while i < len(left_tokens) or j < len(right_tokens):
        left_token = left_tokens[i] if i < len(left_tokens) else None
        right_token = right_tokens[j] if j < len(right_tokens) else None

        if (left_token and left_token[0] == "~") or (
            right_token and right_token[0] == "~"
        ):
            if not left_token or left_token[0] != "~":
                return 1
            if not right_token or right_token[0] != "~":
                return -1
            i += 1
            j += 1
            continue

        if (left_token and left_token[0] == "^") or (
            right_token and right_token[0] == "^"
        ):
            if left_token is None:
                return -1
            if right_token is None:
                return 1
            if left_token[0] != "^":
                return 1
            if right_token[0] != "^":
                return -1
            i += 1
            j += 1
            continue

        if left_token is None or right_token is None:
            break
        left_kind, left_value = left_token
        right_kind, right_value = right_token
        if left_kind != right_kind:
            return 1 if left_kind == "num" else -1
        if left_kind == "num":
            left_number = left_value.lstrip("0")
            right_number = right_value.lstrip("0")
            if len(left_number) != len(right_number):
                return 1 if len(left_number) > len(right_number) else -1
            if left_number != right_number:
                return 1 if left_number > right_number else -1
        elif left_value != right_value:
            return 1 if left_value > right_value else -1
        i += 1
        j += 1

    if i == len(left_tokens) and j == len(right_tokens):
        return 0
    return -1 if i == len(left_tokens) else 1


def _rpm_evr_compare(left: str, right: str) -> int | None:
    """Compare RPM [epoch:]version[-release] values without distro guessing."""
    def parse(value: str) -> tuple[int, str, str | None] | None:
        if not value or len(value) > 512 or not value.isascii():
            return None
        epoch = 0
        if ":" in value:
            raw_epoch, value = value.split(":", 1)
            if not raw_epoch.isdigit() or not value:
                return None
            epoch = int(raw_epoch)
        version, separator, release = value.rpartition("-")
        if separator:
            if not version or not release:
                return None
        else:
            version, release = value, None
        if _rpm_label_compare(version, version) is None:
            return None
        if release is not None and _rpm_label_compare(release, release) is None:
            return None
        return epoch, version, release

    left_parts, right_parts = parse(left), parse(right)
    if left_parts is None or right_parts is None:
        return None
    if left_parts[0] != right_parts[0]:
        return 1 if left_parts[0] > right_parts[0] else -1
    version_result = _rpm_label_compare(left_parts[1], right_parts[1])
    if version_result is None or version_result:
        return version_result
    if left_parts[2] is None or right_parts[2] is None:
        if left_parts[2] is None and right_parts[2] is None:
            return 0
        return -1 if left_parts[2] is None else 1
    return _rpm_label_compare(left_parts[2], right_parts[2])


def _rpm_component_osv_ecosystem(component: ComponentFingerprint) -> str | None:
    """Bind RPM PURLs only to an explicit or unambiguous OSV distro release."""
    purl = component.purl
    if not isinstance(purl, str) or not purl.startswith("pkg:rpm/"):
        return None
    path, separator, query = purl[4:].partition("?")
    path_parts = path.split("/")
    if len(path_parts) < 3 or path_parts[0].casefold() != "rpm":
        return None
    namespace = path_parts[1].casefold()
    base = _RPM_NAMESPACE_ECOSYSTEMS.get(namespace)
    if base is None:
        return None
    qualifiers = (
        dict(parse_qsl(query.split("#", 1)[0], keep_blank_values=True)) if separator else {}
    )
    distro = qualifiers.get("distro", "").casefold()
    explicit = component.ecosystem.strip() if component.ecosystem else None

    release: str | None = None
    redhat_release: str | None = None
    if distro:
        patterns = {
            "almalinux": r"almalinux-(\d+(?:\.\d+)?)",
            "azure-linux": r"azurelinux-(\d+(?:\.\d+)?)",
            "mageia": r"mageia-(\d+(?:\.\d+)?)",
            "openeuler": r"openeuler-(\d{2}\.\d{2})-lts",
            "rocky-linux": r"rocky-(\d+(?:\.\d+)?)",
        }
        pattern = patterns.get(namespace)
        match = re.fullmatch(pattern, distro) if pattern else None
        if match:
            release = match.group(1)
        elif namespace == "redhat":
            redhat_match = re.fullmatch(r"(?:rhel|redhat)-(\d+(?:\.\d+)?)", distro)
            if redhat_match is None:
                return None
            redhat_release = redhat_match.group(1)
        else:
            return None

    if explicit:
        if explicit != base and not explicit.startswith(f"{base}:"):
            return None
        if explicit == base:
            return None
        if release is not None and explicit != f"{base}:{release}":
            return None
        if redhat_release is not None:
            cpe_suffix = explicit.partition(":")[2].split(":")
            if len(cpe_suffix) < 2 or cpe_suffix[1] != redhat_release:
                return None
        if namespace in {"redhat", "suse", "opensuse"} and ":" not in explicit:
            return None
        return explicit

    if release is None:
        return None
    return f"{base}:{release}"


def _purl_distro_ecosystem(value: str | None) -> str | None:
    if not isinstance(value, str) or not value.startswith("pkg:"):
        return None
    package_path, separator, query = value[4:].partition("?")
    if not separator:
        return None
    qualifiers = dict(parse_qsl(query.split("#", 1)[0], keep_blank_values=True))
    distro = qualifiers.get("distro", "").casefold()
    if package_path.startswith("deb/"):
        if distro.startswith("debian-"):
            return "Debian"
        if distro.startswith("ubuntu-"):
            return "Ubuntu"
        return None
    if package_path.startswith("apk/alpine/"):
        release = re.fullmatch(r"(?:alpine-)?v?(\d+)\.(\d+)(?:\.\d+)?", distro)
        if release is None:
            return None
        return f"Alpine:v{release.group(1)}.{release.group(2)}"
    return None


def _component_osv_ecosystem(component: ComponentFingerprint) -> str | None:
    """Resolve only explicit distro identities; never infer a release from package version."""
    purl = component.purl
    explicit = component.ecosystem.strip() if component.ecosystem else None
    if isinstance(purl, str) and purl.startswith("pkg:rpm/"):
        return _rpm_component_osv_ecosystem(component)
    if isinstance(purl, str) and purl.startswith("pkg:apk/alpine/"):
        query = purl[4:].partition("?")[2].split("#", 1)[0]
        qualifiers = dict(parse_qsl(query, keep_blank_values=True))
        derived = _purl_distro_ecosystem(purl)
        explicit_match = (
            re.fullmatch(r"Alpine:v(\d+)\.(\d+)", explicit, flags=re.IGNORECASE)
            if explicit else None
        )
        if "distro" in qualifiers and derived is None:
            return None
        if derived is not None:
            if explicit_match and explicit.casefold() != derived.casefold():
                return None
            return derived
        if explicit_match:
            return f"Alpine:v{explicit_match.group(1)}.{explicit_match.group(2)}"
        return None
    return _purl_distro_ecosystem(purl) or explicit


def _version_key(value: str, ecosystem: str, range_type: str) -> tuple[int, ...] | None:
    """Compare only stable numeric release versions with deliberately narrow semantics."""
    if not _NUMERIC_VERSION.fullmatch(value):
        return None
    if range_type == "SEMVER" and ecosystem.casefold() not in {"npm", "crates.io"}:
        return None
    if range_type == "ECOSYSTEM" and ecosystem.casefold() not in {"pypi", "npm", "crates.io"}:
        return None
    if range_type not in {"SEMVER", "ECOSYSTEM"}:
        return None
    parts = tuple(int(part) for part in value.split("."))
    if ecosystem.casefold() in {"npm", "crates.io"} and len(parts) != 3:
        return None
    if len(parts) > 8:
        return None
    return parts


def _compare_versions(left: str, right: str, ecosystem: str, range_type: str) -> int | None:
    if range_type == "ECOSYSTEM" and (
        ecosystem.split(":", 1)[0].casefold() in {
            value.casefold() for value in _RPM_NAMESPACE_ECOSYSTEMS.values()
        }
    ):
        return _rpm_evr_compare(left, right)
    if range_type == "ECOSYSTEM" and ecosystem.casefold() in {"debian", "ubuntu"}:
        return _debian_version_compare(left, right)
    if range_type == "ECOSYSTEM" and re.fullmatch(
        r"alpine:v\d+\.\d+", ecosystem, flags=re.IGNORECASE
    ):
        return _apk_version_compare(left, right)
    left_key = _version_key(left, ecosystem, range_type)
    right_key = _version_key(right, ecosystem, range_type)
    if left_key is None or right_key is None:
        return None
    width = max(len(left_key), len(right_key))
    left_key += (0,) * (width - len(left_key))
    right_key += (0,) * (width - len(right_key))
    return (left_key > right_key) - (left_key < right_key)


def _range_contains(
    events: Sequence[dict[str, str]], version: str, ecosystem: str, range_type: str
) -> bool | None:
    """Evaluate OSV introduced/fixed/last_affected/limit intervals."""
    if not events:
        return None
    intervals: list[tuple[str, str | None, str | None]] = []
    introduced: str | None = None
    for event in events:
        if len(event) != 1:
            return None
        key, boundary = next(iter(event.items()))
        if key == "introduced":
            if introduced is not None or not boundary:
                return None
            introduced = boundary
        elif key in _RANGE_END_EVENTS:
            if introduced is None or not boundary:
                return None
            intervals.append((introduced, boundary, key))
            introduced = None
        else:
            return None
    if introduced is not None:
        intervals.append((introduced, None, None))
    if not intervals:
        return None

    matched_any = False
    for lower, upper, upper_kind in intervals:
        lower_cmp = _compare_versions(version, lower, ecosystem, range_type)
        if lower_cmp is None:
            return None
        if lower_cmp < 0:
            continue
        if upper is not None:
            upper_cmp = _compare_versions(version, upper, ecosystem, range_type)
            if upper_cmp is None:
                return None
            if upper_kind in {"fixed", "limit"} and upper_cmp >= 0:
                continue
            if upper_kind == "last_affected" and upper_cmp > 0:
                continue
        matched_any = True
    return matched_any


def _purl_identity(value: str | None) -> str | None:
    if not isinstance(value, str) or not value.startswith("pkg:"):
        return None
    path_and_suffix = value[4:]
    path_and_subpath = path_and_suffix.split("#", 1)
    path_and_qualifiers = path_and_subpath[0].split("?", 1)
    path = path_and_qualifiers[0]
    qualifiers = path_and_qualifiers[1] if len(path_and_qualifiers) == 2 else None
    subpath = path_and_subpath[1] if len(path_and_subpath) == 2 else None
    if not path or "/" not in path:
        return None
    prefix, final = path.rsplit("/", 1)
    if "@" in final:
        final = final.rsplit("@", 1)[0]
    if not final:
        return None
    identity = f"{prefix}/{final}"
    if qualifiers is not None:
        identity += f"?{qualifiers}"
    if subpath is not None:
        identity += f"#{subpath}"
    return identity


def _purl_parts(value: str | None) -> tuple[str | None, str | None]:
    identity = _purl_identity(value)
    if identity is None:
        return None, None
    package_path = identity.split("?", 1)[0].split("#", 1)[0]
    package_type, package_name = package_path.split("/", 1)
    return package_type.casefold(), package_name.rsplit("/", 1)[-1]



def _purl_base_identity(value: str | None) -> str | None:
    if not isinstance(value, str) or not value.startswith("pkg:"):
        return None
    package_path = value[4:].split("?", 1)[0].split("#", 1)[0]
    if "/" not in package_path:
        return None
    prefix, final = package_path.rsplit("/", 1)
    final = final.rsplit("@", 1)[0]
    return f"{prefix}/{final}" if final else None


def _package_matches(affected: ComponentAffectedPackage, component: ComponentFingerprint) -> bool:
    component_purl = _purl_identity(component.purl)
    affected_purl = _purl_identity(affected.purl)
    if affected_purl is not None:
        if component_purl == affected_purl:
            if (
                isinstance(component.purl, str)
                and component.purl.startswith(("pkg:apk/alpine/", "pkg:rpm/"))
            ):
                expected_ecosystem = _component_osv_ecosystem(component)
                return (
                    expected_ecosystem is not None
                    and affected.ecosystem is not None
                    and affected.ecosystem.casefold() == expected_ecosystem.casefold()
                )
            return True
        if (
            isinstance(component.purl, str)
            and isinstance(affected.purl, str)
            and (
                component.purl.startswith("pkg:apk/alpine/")
                and affected.purl.startswith("pkg:apk/alpine/")
                or component.purl.startswith("pkg:rpm/")
                and affected.purl.startswith("pkg:rpm/")
            )
        ):
            expected_ecosystem = _component_osv_ecosystem(component)
            return (
                expected_ecosystem is not None
                and affected.ecosystem is not None
                and affected.ecosystem.casefold() == expected_ecosystem.casefold()
                and _purl_base_identity(component.purl) == _purl_base_identity(affected.purl)
            )
        return False

    purl_type, purl_name = _purl_parts(component.purl)
    expected_ecosystem = (
        _component_osv_ecosystem(component)
        or _PURL_ECOSYSTEMS.get(purl_type or "")
    )
    if not affected.ecosystem or not expected_ecosystem:
        return False
    if affected.ecosystem.casefold() != expected_ecosystem.casefold():
        return False

    expected_names = {component.name}
    if purl_name:
        expected_names.add(purl_name)
    return bool(affected.name and affected.name in expected_names)


def _component_version(component: ComponentFingerprint) -> str | None:
    purl_version: str | None = None
    purl = component.purl
    if isinstance(purl, str) and purl.startswith("pkg:"):
        path = purl[4:].split("?", 1)[0].split("#", 1)[0]
        final = path.rsplit("/", 1)[-1]
        if "@" in final:
            purl_version = final.rsplit("@", 1)[1] or None
    explicit_version = component.version.strip() if component.version else None
    if explicit_version and purl_version and explicit_version != purl_version:
        return None
    if isinstance(purl, str) and purl.startswith("pkg:rpm/"):
        query = purl[4:].partition("?")[2].split("#", 1)[0]
        qualifiers = dict(parse_qsl(query, keep_blank_values=True))
        epoch = qualifiers.get("epoch", "0")
        if not epoch.isdigit():
            return None
        version = purl_version or explicit_version
        if version is None:
            return None
        if ":" in version:
            return None
        return f"{epoch}:{version}"
    return explicit_version or purl_version


def evaluate_osv_advisory(
    advisory: ComponentAdvisory, component: ComponentFingerprint
) -> tuple[Applicability, str]:
    """Return a component-specific tri-state assessment; never guess unknown versions."""
    version = _component_version(component)
    if version is None:
        return "unknown", "The SBOM component has no exact version to evaluate."

    matching_packages = [
        package for package in advisory.affected_packages if _package_matches(package, component)
    ]
    if not matching_packages:
        return "unknown", (
            "OSV returned no affected-package identity that can be bound exactly "
            "to this component; advisory presence is not an applicability match."
        )

    package_results: list[bool | None] = []
    for package in matching_packages:
        rpm_ecosystem = package.ecosystem.split(":", 1)[0].casefold() in {
            value.casefold() for value in _RPM_NAMESPACE_ECOSYSTEMS.values()
        }
        if rpm_ecosystem and package.versions:
            explicit_matches = [
                _rpm_evr_compare(version, candidate) for candidate in package.versions
            ]
            if any(result == 0 for result in explicit_matches):
                package_results.append(True)
                continue
            if any(result is None for result in explicit_matches):
                package_results.append(None)
                continue
        elif version in package.versions:
            package_results.append(True)
            continue
        if package.ranges:
            range_results: list[bool | None] = []
            for range_record in package.ranges:
                events = range_record.get("events")
                if not isinstance(events, list) or not all(
                    isinstance(item, dict) for item in events
                ):
                    range_results.append(None)
                    continue
                range_results.append(
                    _range_contains(
                        events,
                        version,
                        package.ecosystem or _component_osv_ecosystem(component) or "",
                        str(range_record.get("type", "")),
                    )
                )
            if any(result is True for result in range_results):
                package_results.append(True)
            elif range_results and all(result is False for result in range_results):
                package_results.append(False)
            else:
                package_results.append(None)
        elif package.versions:
            package_results.append(False)
        else:
            package_results.append(None)

    if any(result is True for result in package_results):
        return "affected", (
            f"Exact package identity matched and version {version} is explicitly listed "
            "or falls within a supported OSV affected range."
        )
    if package_results and all(result is False for result in package_results):
        return "not_affected", (
            f"Exact package identity matched, but version {version} is outside the "
            "published explicit versions and supported affected ranges."
        )
    return "unknown", (
        "Package identity matched, but OSV version syntax or range semantics are not "
        "supported safely; no applicability conclusion was made."
    )
