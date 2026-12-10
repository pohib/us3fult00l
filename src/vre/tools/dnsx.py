"""ProjectDiscovery dnsx adapter for bounded DNS record inventory."""
from __future__ import annotations
import ipaddress
import json
from dataclasses import dataclass
from vre.tools.adapter import ProcessResult, ToolAvailability, ToolCommand, probe_tool_version
from vre.tools.registry import ToolCapability, create_default_tool_registry
from vre.tools.subfinder import SubfinderAdapter

@dataclass(frozen=True)
class DnsRecordObservation:
    domain: str
    a: tuple[str,...]=()
    aaaa: tuple[str,...]=()
    cname: tuple[str,...]=()
    mx: tuple[str,...]=()
    ns: tuple[str,...]=()
    txt: tuple[str,...]=()

class DnsxAdapter:
    RECORD_FIELDS=("a","aaaa","cname","mx","ns","txt")
    def __init__(self,binary_name: str="dnsx")->None:
        self.binary_name=binary_name
        self._capability=create_default_tool_registry().get("dnsx")
        if self._capability is None: raise RuntimeError("dnsx capability is missing from the built-in registry.")
    @property
    def capability(self)->ToolCapability: return self._capability
    async def detect(self)->ToolAvailability:
        return await probe_tool_version(self.binary_name,tool_id="dnsx",version_args=("-version",),
            version_pattern=r"(?i)dnsx\s+v?([0-9]+(?:\.[0-9]+){1,2})",minimum_version=(1,0,0))
    @staticmethod
    def normalize_target(target: str)->str:
        if not isinstance(target,str) or any(c in target for c in "\r\n\x00"):
            raise ValueError("dnsx target must be one explicit DNS domain.")
        value=target.strip()
        if value.startswith("*.") or any(c in value for c in ("/",":","://")):
            raise ValueError("dnsx accepts one DNS domain, not wildcard, URL, IP, or CIDR.")
        try: return SubfinderAdapter.normalize_target(value)
        except ValueError as exc: raise ValueError("dnsx target must be one valid DNS domain.") from exc
    def build_command(self,*,target: str,executable_path: str|None=None)->ToolCommand:
        domain=self.normalize_target(target)
        return ToolCommand(executable=executable_path or self.binary_name,
            args=("-l","-","-a","-aaaa","-cname","-mx","-ns","-txt","-json","-silent",
                  "-retry","0","-timeout","2","-t","1","-rl","5"),
            target=domain,stdin_data=(domain+"\n").encode("ascii"))
    @staticmethod
    def _values(item:dict[str,object],key:str,line:int)->tuple[str,...]:
        raw=item.get(key,[])
        if raw is None:return ()
        if isinstance(raw,str):values=[raw]
        elif isinstance(raw,list) and all(isinstance(v,str) for v in raw):values=raw
        else:raise ValueError(f"dnsx JSONL line {line} has invalid {key!r} records.")
        return tuple(sorted({v.strip() for v in values if v.strip()}))
    def parse_output(self,process:ProcessResult,*,target:str)->tuple[DnsRecordObservation,...]:
        domain=self.normalize_target(target)
        try:output=process.stdout.decode("utf-8",errors="strict")
        except UnicodeDecodeError as exc:raise ValueError("dnsx output is not valid UTF-8.") from exc
        found={}
        for number,line in enumerate(output.splitlines(),1):
            if not line.strip():continue
            try:item=json.loads(line)
            except json.JSONDecodeError as exc:raise ValueError(f"Invalid dnsx JSONL at line {number}: {exc.msg}") from exc
            if not isinstance(item,dict):raise ValueError(f"dnsx JSONL line {number} is not an object.")
            host=item.get("host")
            if not isinstance(host,str) or not host.strip():raise ValueError(f"dnsx JSONL line {number} has no host.")
            host=self.normalize_target(host)
            if host!=domain:continue
            values={k:self._values(item,k,number) for k in self.RECORD_FIELDS}
            ips={}
            for key,version in (("a",4),("aaaa",6)):
                valid=set()
                for value in values[key]:
                    try:address=ipaddress.ip_address(value)
                    except ValueError:continue
                    if address.version==version:valid.add(address.compressed)
                ips[key]=tuple(sorted(valid))
            current=DnsRecordObservation(domain,ips["a"],ips["aaaa"],values["cname"],values["mx"],values["ns"],values["txt"])
            previous=found.get(host)
            if previous:current=DnsRecordObservation(domain,*(tuple(sorted(set(getattr(previous,k))|set(getattr(current,k)))) for k in self.RECORD_FIELDS))
            found[host]=current
        return tuple(found[k] for k in sorted(found))
