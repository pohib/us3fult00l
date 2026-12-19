"""ProjectDiscovery dnsx adapter for bounded DNS record inventory."""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass

from vre.application.tool_profiles import ToolOptionProfileStore, validate_tool_additional_args
from vre.tools.adapter import (
    ProcessResult,
    ToolAvailability,
    ToolCommand,
    probe_tool_version,
)
from vre.tools.registry import ToolCapability, create_default_tool_registry
from vre.tools.subfinder import SubfinderAdapter


@dataclass(frozen=True)
class DnsRecordObservation:
    domain: str
    a: tuple[str, ...] = ()
    aaaa: tuple[str, ...] = ()
    cname: tuple[str, ...] = ()
    mx: tuple[str, ...] = ()
    ns: tuple[str, ...] = ()
    txt: tuple[str, ...] = ()
    srv: tuple[str, ...] = ()
    soa: tuple[str, ...] = ()
    caa: tuple[str, ...] = ()


def _validate_record_hostname(value: str, *, record_type: str, line_number: int) -> None:
    if value != value.strip():
        raise ValueError(
            f"dnsx JSONL line {line_number} has invalid {record_type} hostname {value!r}."
        )
    candidate = value[:-1] if value.endswith(".") else value
    if not candidate or candidate.endswith("."):
        raise ValueError(
            f"dnsx JSONL line {line_number} has invalid {record_type} hostname {value!r}."
        )
    try:
        SubfinderAdapter.normalize_target(candidate)
    except ValueError as exc:
        raise ValueError(
            f"dnsx JSONL line {line_number} has invalid {record_type} hostname {value!r}."
        ) from exc


class DnsxAdapter:
    """Build one-domain DNS queries and normalize dnsx JSONL output."""

    RECORD_FIELDS = ("a", "aaaa", "cname", "mx", "ns", "txt", "srv", "soa", "caa")

    def __init__(
        self, binary_name: str = "dnsx", *,
        profile_store: ToolOptionProfileStore | None = None,
    ) -> None:
        self.binary_name = binary_name
        capability = create_default_tool_registry().get("dnsx")
        if capability is None:
            raise RuntimeError("dnsx capability is missing from the built-in registry.")
        self._capability = capability
        self._profile_store = profile_store or ToolOptionProfileStore()

    @property
    def capability(self) -> ToolCapability:
        return self._capability

    async def detect(self) -> ToolAvailability:
        return await probe_tool_version(
            self.binary_name,
            tool_id="dnsx",
            version_args=("-version",),
            version_pattern=r"(?i)dnsx\s+v?([0-9]+(?:\.[0-9]+){1,2})",
            minimum_version=(1, 0, 0),
        )

    @staticmethod
    def normalize_target(target: str) -> str:
        if not isinstance(target, str) or any(char in target for char in "\r\n\x00"):
            raise ValueError("dnsx target must be one explicit DNS domain.")
        value = target.strip()
        if "*" in value or any(char in value for char in ("/", ":", "://")):
            raise ValueError(
                "dnsx accepts one DNS domain, not a wildcard, URL, IP, or CIDR."
            )
        try:
            ipaddress.ip_address(value)
        except ValueError:
            pass
        else:
            raise ValueError("dnsx target must be a DNS domain, not an IP address.")
        try:
            return SubfinderAdapter.normalize_target(value)
        except ValueError as exc:
            raise ValueError("dnsx target must be one valid DNS domain.") from exc

    def build_command(
        self, *, target: str, options: dict[str, object] | None = None,
        executable_path: str | None = None
    ) -> ToolCommand:
        domain = self.normalize_target(target)
        resolved = self._profile_store.resolve_options(self._capability, options or {})
        args = ["-l", "-", "-json", "-silent"]
        for key, flag in (
            ("a_records", "-a"), ("aaaa_records", "-aaaa"),
            ("cname_records", "-cname"), ("mx_records", "-mx"),
            ("ns_records", "-ns"), ("txt_records", "-txt"),
            ("srv_records", "-srv"), ("soa_records", "-soa"),
            ("caa_records", "-caa"),
        ):
            if resolved.get(key, True):
                args.append(flag)
        for key, flag, default in (
            ("retries", "-retry", 1), ("timeout", "-timeout", 2),
            ("threads", "-t", 1), ("rate_limit", "-rl", 5),
        ):
            value = resolved.get(key, default)
            args.extend((flag, str(value)))
        additional = validate_tool_additional_args(
            "dnsx",
            str(resolved.get("additional_args", "[]")),
        )
        args.extend(additional)
        return ToolCommand(
            executable=executable_path or self.binary_name,
            args=tuple(args),
            target=domain,
            stdin_data=(domain + "\n").encode("ascii"),
        )

    @staticmethod
    def _values(
        item: dict[str, object], key: str, line_number: int
    ) -> tuple[str, ...]:
        raw = item.get(key, [])
        if raw is None:
            return ()
        if isinstance(raw, str):
            values = [raw]
        elif isinstance(raw, list) and all(isinstance(value, str) for value in raw):
            values = raw
        else:
            raise ValueError(
                f"dnsx JSONL line {line_number} has invalid {key!r} records."
            )
        return tuple(sorted({value for value in values if value.strip()}))

    @staticmethod
    def _soa_values(
        item: dict[str, object], line_number: int
    ) -> tuple[str, ...]:
        raw = item.get("soa", [])
        if raw is None:
            return ()
        if not isinstance(raw, list) or not all(isinstance(value, dict) for value in raw):
            raise ValueError(f"dnsx JSONL line {line_number} has invalid 'soa' records.")
        normalized: set[str] = set()
        for record in raw:
            assert isinstance(record, dict)
            for key in ("name", "ns", "mailbox"):
                value = record.get(key)
                if value is not None:
                    if not isinstance(value, str):
                        raise ValueError(
                            f"dnsx JSONL line {line_number} has invalid SOA {key!r}."
                        )
                    _validate_record_hostname(
                        value, record_type=f"SOA {key}", line_number=line_number
                    )
            for key in ("serial", "refresh", "retry", "expire", "minttl"):
                value = record.get(key)
                if value is not None and (
                    isinstance(value, bool) or not isinstance(value, int)
                    or not 0 <= value <= 4294967295
                ):
                    raise ValueError(
                        f"dnsx JSONL line {line_number} has invalid SOA integer {key!r}."
                    )
            normalized.add(json.dumps(
                record, ensure_ascii=False, sort_keys=True, separators=(",", ":")
            ))
        return tuple(sorted(normalized))

    def parse_output(
        self, process: ProcessResult, *, target: str
    ) -> tuple[DnsRecordObservation, ...]:
        domain = self.normalize_target(target)
        try:
            output = process.stdout.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ValueError("dnsx output is not valid UTF-8.") from exc

        found: dict[str, DnsRecordObservation] = {}
        for line_number, line in enumerate(output.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"Invalid dnsx JSONL at line {line_number}: {exc.msg}"
                ) from exc
            if not isinstance(item, dict):
                raise ValueError(f"dnsx JSONL line {line_number} is not an object.")
            raw_host = item.get("host")
            if not isinstance(raw_host, str) or not raw_host.strip():
                raise ValueError(f"dnsx JSONL line {line_number} has no host.")
            host = self.normalize_target(raw_host)
            if host != domain:
                continue

            values = {
                key: (
                    self._soa_values(item, line_number)
                    if key == "soa"
                    else self._values(item, key, line_number)
                )
                for key in self.RECORD_FIELDS
            }
            # Validate hostname-bearing records before inventory persistence while
            # retaining original DNS values for provenance.
            for key in ("cname", "ns"):
                for value in values[key]:
                    _validate_record_hostname(
                        value, record_type=key.upper(), line_number=line_number
                    )
            for value in values["srv"]:
                if value != ".":
                    _validate_record_hostname(
                        value, record_type="SRV", line_number=line_number
                    )
            for value in values["mx"]:
                fields = value.split()
                if (
                    len(fields) != 2
                    or value != " ".join(fields)
                    or not fields[0].isdigit()
                ):
                    raise ValueError(
                        f"dnsx JSONL line {line_number} has invalid MX record {value!r}."
                    )
                preference = int(fields[0])
                if not 0 <= preference <= 65535:
                    raise ValueError(
                        f"dnsx JSONL line {line_number} has out-of-range MX preference "
                        f"in {value!r}."
                    )
                _validate_record_hostname(
                    fields[1], record_type="MX", line_number=line_number
                )
            normalized_ips: dict[str, tuple[str, ...]] = {}
            for key, version in (("a", 4), ("aaaa", 6)):
                addresses: set[str] = set()
                for value in values[key]:
                    try:
                        address = ipaddress.ip_address(value)
                    except ValueError as exc:
                        raise ValueError(
                            f"dnsx JSONL line {line_number} has invalid {key.upper()} "
                            f"address {value!r}."
                        ) from exc
                    if address.version != version:
                        raise ValueError(
                            f"dnsx JSONL line {line_number} has an IPv{address.version} "
                            f"address in the {key.upper()} record field."
                        )
                    addresses.add(address.compressed)
                normalized_ips[key] = tuple(sorted(addresses))

            observation = DnsRecordObservation(
                domain=host,
                a=normalized_ips["a"],
                aaaa=normalized_ips["aaaa"],
                cname=values["cname"],
                mx=values["mx"],
                ns=values["ns"],
                txt=values["txt"],
                srv=values["srv"],
                soa=values["soa"],
                caa=values["caa"],
            )
            previous = found.get(host)
            if previous is not None:
                observation = DnsRecordObservation(
                    domain=host,
                    **{
                        key: tuple(
                            sorted(set(getattr(previous, key)) | set(getattr(observation, key)))
                        )
                        for key in self.RECORD_FIELDS
                    },
                )
            found[host] = observation

        return tuple(found[key] for key in sorted(found))
