import asyncio
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import pytest

from vre.core.models import (
    ComponentFingerprint,
    HostFingerprint,
    ParseResult,
    ServiceFingerprint,
    ServiceResearch,
)
from vre.core.tasks import TaskAction, TaskStatus
from vre.poc_engine import create_poc, get_poc_execution_attempt, start_poc_execution_attempt
from vre.storage import (
    claim_next_task,
    create_engagement,
    create_project,
    create_task,
    get_engagement_findings,
    get_engagement_report_source,
    get_report,
    get_task,
    get_task_artifact,
    list_asset_observations,
    list_asset_relationships,
    list_assets,
    list_task_artifacts,
    list_task_events,
    set_engagement_status,
    transition_task_record,
)
from vre.tools.adapter import ExecutionDenied, ExecutionTimedOut, ProcessResult
from vre.tools.execution import NmapExecutionService
from vre.worker import TaskWorker, WorkerConfig


def _queued_nmap_task():
    project = create_project("Worker integration")
    engagement = create_engagement(
        project.project_id,
        "Worker integration engagement",
        operating_mode="automated",
        scope_mode="unscoped",
        execution_impact_profile="active",
    )
    task = create_task(
        engagement_id=engagement.engagement_id,
        task_type="network_discovery",
        target="198.51.100.91",
        action="active_scanning",
        tool_id="nmap",
        idempotency_key="worker-integration-001",
        created_by="worker-test",
        input_data={"profile": "quick_tcp"},
        third_party=False,
    )
    return engagement, task


def test_worker_dispatches_top_udp_profile_through_scope_checked_service(monkeypatch) -> None:
    project = create_project("Worker top UDP profile")
    engagement = create_engagement(
        project.project_id,
        "Worker top UDP engagement",
        operating_mode="automated",
        scope_mode="unscoped",
        execution_impact_profile="active",
    )
    task = create_task(
        engagement_id=engagement.engagement_id,
        task_type="network_discovery",
        target="198.51.100.91",
        action="active_scanning",
        tool_id="nmap",
        idempotency_key="worker-top-udp-001",
        created_by="worker-test",
        input_data={
            "profile": "top_udp",
            "enrich": False,
            "scripts": "http-title",
            "service_version": True,
            "default_scripts": False,
            "os_detection": True,
            "arp_discovery": True,
            "host_timeout": "2m",
            "scan_delay": "250ms",
            "max_rate": 120,
            "source_port": 53000,
            "additional_args": '["--data-length","24"]',
        },
        third_party=False,
    )
    calls = []

    async def fake_profile(
        self, *, engagement_id, target, profile, third_party, task_id=None, attempt=1,
        **options,
    ):
        calls.append({
            "engagement_id": engagement_id,
            "target": target,
            "profile": profile,
            "third_party": third_party,
            "task_id": task_id,
            "attempt": attempt,
            "options": options,
        })
        return SimpleNamespace(
            process=ProcessResult(
                exit_code=0,
                stdout=b"<nmaprun />",
                stderr=b"",
                started_at=datetime.now(UTC),
                finished_at=datetime.now(UTC) + timedelta(milliseconds=1),
                duration_seconds=0.001,
            ),
            parsed=ParseResult(parser="nmap_xml", source_name="top-udp.xml", services=[]),
            parse_error=None,
            preflight_decision=SimpleNamespace(decision_id=task.scope_decision_id),
            tool_version="7.99",
        )

    monkeypatch.setattr(
        NmapExecutionService, "run_discovery_profile", fake_profile
    )
    worker = TaskWorker(WorkerConfig(worker_id="worker-top-udp-test"))

    assert asyncio.run(worker.run_once(engagement_id=engagement.engagement_id)) is True
    completed = get_task(task.task_id)
    assert completed is not None and completed.status is TaskStatus.SUCCEEDED
    assert calls == [{
        "engagement_id": engagement.engagement_id,
        "target": task.target,
        "profile": "top_udp",
        "third_party": False,
        "task_id": task.task_id,
        "attempt": 1,
        "options": {
            "scripts": "http-title",
            "service_version": True,
            "default_scripts": False,
            "os_detection": True,
            "arp_discovery": True,
            "host_timeout": "2m",
            "scan_delay": "250ms",
            "max_rate": 120,
            "source_port": 53000,
            "additional_args": '["--data-length","24"]',
        },
    }]


def test_worker_dispatches_combined_tcp_udp_profile(monkeypatch) -> None:
    project = create_project("Worker combined TCP UDP profile")
    engagement = create_engagement(
        project.project_id,
        "Worker combined TCP UDP engagement",
        operating_mode="automated",
        scope_mode="unscoped",
        execution_impact_profile="active",
    )
    task = create_task(
        engagement_id=engagement.engagement_id,
        task_type="network_discovery",
        target="198.51.100.91",
        action="active_scanning",
        tool_id="nmap",
        idempotency_key="worker-combined-tcp-udp-001",
        created_by="worker-test",
        input_data={"profile": "tcp_udp", "enrich": False},
        third_party=False,
    )
    calls = []

    async def fake_profile(
        self, *, engagement_id, target, profile, third_party, task_id=None, attempt=1
    ):
        calls.append(profile)
        return SimpleNamespace(
            process=ProcessResult(
                exit_code=0,
                stdout=b"<nmaprun />",
                stderr=b"",
                started_at=datetime.now(UTC),
                finished_at=datetime.now(UTC) + timedelta(milliseconds=1),
                duration_seconds=0.001,
            ),
            parsed=ParseResult(parser="nmap_xml", source_name="combined.xml", services=[]),
            parse_error=None,
            preflight_decision=SimpleNamespace(decision_id=task.scope_decision_id),
            tool_version="7.99",
        )

    monkeypatch.setattr(NmapExecutionService, "run_discovery_profile", fake_profile)
    worker = TaskWorker(WorkerConfig(worker_id="worker-combined-tcp-udp-test"))

    assert asyncio.run(worker.run_once(engagement_id=engagement.engagement_id)) is True
    completed = get_task(task.task_id)
    assert completed is not None and completed.status is TaskStatus.SUCCEEDED
    assert calls == ["tcp_udp"]


def test_worker_detects_versions_for_all_discovered_tcp_ports(monkeypatch) -> None:
    project = create_project("Worker top TCP profile")
    engagement = create_engagement(
        project.project_id,
        "Worker top TCP engagement",
        operating_mode="automated",
        scope_mode="unscoped",
        execution_impact_profile="active",
    )
    task = create_task(
        engagement_id=engagement.engagement_id,
        task_type="network_discovery",
        target="198.51.100.92",
        action="active_scanning",
        tool_id="nmap",
        idempotency_key="worker-top-tcp-001",
        created_by="worker-test",
        input_data={"profile": "top_tcp", "enrich": False},
        third_party=False,
    )
    services = [
        ServiceFingerprint(
            host=task.target,
            port=port,
            protocol="tcp",
            service="unknown",
            source="nmap_xml",
        )
        for port in range(1, 102)
    ]
    requested_ports = []

    async def fake_profile(
        self, *, engagement_id, target, profile, third_party, task_id=None, attempt=1
    ):
        now = datetime.now(UTC)
        return SimpleNamespace(
            process=ProcessResult(
                exit_code=0,
                stdout=b"<nmaprun />",
                stderr=b"",
                started_at=now,
                finished_at=now + timedelta(milliseconds=1),
                duration_seconds=0.001,
            ),
            parsed=ParseResult(
                parser="nmap_xml",
                source_name="top-tcp.xml",
                services=services,
            ),
            parse_error=None,
            preflight_decision=SimpleNamespace(decision_id=task.scope_decision_id),
            tool_version="7.99",
        )

    async def fake_service_detection(
        self, *, engagement_id, target, ports, third_party, task_id, attempt=1
    ):
        requested_ports.extend(ports)
        return SimpleNamespace(
            process=None,
            parsed=None,
            parse_error=None,
            denied_ports=(),
        )

    monkeypatch.setattr(NmapExecutionService, "run_discovery_profile", fake_profile)
    monkeypatch.setattr(
        NmapExecutionService, "run_service_detection", fake_service_detection
    )
    worker = TaskWorker(WorkerConfig(worker_id="worker-top-tcp-test"))

    assert asyncio.run(worker.run_once(engagement_id=engagement.engagement_id)) is True
    completed = get_task(task.task_id)
    assert completed is not None and completed.status is TaskStatus.SUCCEEDED
    assert requested_ports == list(range(1, 102))
    report = get_report(completed.result["report_id"])
    assert report is not None
    assert not any("limited to the first 100" in warning for warning in report.warnings)


def test_worker_executes_nmap_and_persists_raw_and_normalized_artifacts(monkeypatch) -> None:
    engagement, task = _queued_nmap_task()
    raw_xml = b"<nmaprun><host /></nmaprun>"

    async def fake_run(
        self, *, engagement_id, target, third_party, task_id=None, attempt=1
    ):
        assert engagement_id == engagement.engagement_id
        assert target == task.target
        assert third_party is False
        assert task_id == task.task_id
        return SimpleNamespace(
            process=ProcessResult(
                exit_code=0,
                stdout=raw_xml,
                stderr=b"",
                started_at=datetime.now(UTC),
                finished_at=datetime.now(UTC) + timedelta(milliseconds=10),
                duration_seconds=0.01,
            ),
            parsed=ParseResult(
                parser="nmap_xml",
                source_name=f"nmap-{task.task_id}.xml",
                hosts=[
                    HostFingerprint(
                        address=task.target,
                        hostname="www.example.com",
                        status="up",
                        os_matches=["Linux"],
                    )
                ],
                services=[
                    ServiceFingerprint(
                        host=task.target,
                        port=443,
                        protocol="tcp",
                        state="open",
                        service="https",
                        product="nginx",
                        version="1.25",
                        source="nmap_xml",
                    )
                ],
                components=[
                    ComponentFingerprint(
                        name="openssl",
                        version="3.0.2",
                        purl="pkg:generic/openssl@3.0.2",
                        source_format="cyclonedx",
                    )
                ],
            ),
            parse_error=None,
            preflight_decision=SimpleNamespace(decision_id=task.scope_decision_id),
            tool_version="7.99",
        )

    async def fake_service_detection(self, **kwargs):
        return None

    monkeypatch.setattr(NmapExecutionService, "run_quick_tcp", fake_run)
    monkeypatch.setattr(
        NmapExecutionService, "run_service_detection", fake_service_detection
    )
    monkeypatch.setattr("vre.worker.research_services", lambda services: ([], [], []))
    worker = TaskWorker(WorkerConfig(worker_id="worker-integration-test"))

    assert asyncio.run(worker.run_once(engagement_id=engagement.engagement_id)) is True

    completed = get_task(task.task_id)
    assert completed is not None
    assert completed.status is TaskStatus.SUCCEEDED
    assert completed.worker_id is None
    report_id = completed.result["report_id"]
    report = get_report(report_id)
    assert report is not None
    assert report.engagement_id == engagement.engagement_id
    source_record = get_engagement_report_source(engagement.engagement_id, report_id)
    assert source_record is not None
    assert source_record["content"] == raw_xml
    # Simulate a legacy Worker report whose raw bytes only exist as a Task Artifact.
    from vre.storage import _connect

    with _connect() as connection:
        connection.execute(
            "DELETE FROM report_source_artifacts WHERE report_id = ?",
            (report_id,),
        )
    source_record = get_engagement_report_source(engagement.engagement_id, report_id)
    assert source_record is not None
    assert source_record["source_kind"] == "task_artifact"
    assert source_record["source_task_id"] == task.task_id
    assert source_record["source_attempt"] == 1
    assert source_record["content"] == raw_xml
    from vre.core.evidence_resolver import resolve_core_evidence_sources

    resolved_evidence = resolve_core_evidence_sources(
        engagement.engagement_id,
        [{
            "source_type": "network_report_artifact",
            "source_id": str(report_id),
            "target": task.target,
        }],
        load_kubernetes_analysis=lambda *_args: None,
        load_network_report=get_engagement_report_source,
    )
    assert {"network.hosts", "network.services"} <= set(resolved_evidence)
    assert source_record["source_kind"] == "task_artifact"
    assert report.origin_task_id == task.task_id
    assert report.origin_task_attempt == 1
    assert report.components[0].purl == "pkg:generic/openssl@3.0.2"
    assert report.component_research[0].component.purl == "pkg:generic/openssl@3.0.2"
    assert report.component_research[0].lookup_status == "not_attempted"
    inventory = list_assets(engagement.engagement_id)
    assets = {
        (item["asset"].asset_type, item["asset"].canonical_value): item["asset"]
        for item in inventory
    }
    assert set(assets) == {
        ("ip_address", task.target),
        ("hostname", "www.example.com"),
        ("network_service", f"tcp://{task.target}:443"),
        ("software_component", "pkg:generic/openssl@3.0.2"),
    }
    service_asset = assets[("network_service", f"tcp://{task.target}:443")]
    service_observations = list_asset_observations(
        service_asset.asset_id, engagement.engagement_id
    )
    assert len(service_observations) == 1
    assert service_observations[0].source == "nmap"
    assert service_observations[0].confidence == "unverified"
    relationships = list_asset_relationships(engagement.engagement_id)
    assert len(relationships) == 1
    assert relationships[0].relationship_type == "hosts_service"
    assert relationships[0].confidence == "unverified"
    assert relationships[0].evidence["port"] == 443
    assert relationships[0].evidence["inference"] is False
    assert completed.result["assets_observed"] == 3
    assert completed.result["service_assets"] == 1
    assert completed.result["asset_relationships"] == 1
    artifacts = list_task_artifacts(task.task_id)
    assert {item["name"] for item in artifacts} == {
        f"nmap-{task.task_id}-attempt-1.xml",
        f"nmap-{task.task_id}-attempt-1.normalized.json",
        f"aptt-report-{task.task_id}-attempt-1.json",
    }
    raw_artifact = next(item for item in artifacts if item["name"].endswith(".xml"))
    assert raw_artifact["size_bytes"] == len(raw_xml)


def test_worker_executes_subfinder_and_persists_domain_observations(monkeypatch) -> None:
    from vre.tools.subfinder import SubdomainObservation
    from vre.tools.subfinder_execution import SubfinderExecutionService

    project = create_project("Worker Subfinder")
    engagement = create_engagement(
        project.project_id,
        "Passive subdomain enumeration",
        operating_mode="automated",
        scope_mode="unscoped",
    )
    task = create_task(
        engagement_id=engagement.engagement_id,
        task_type="external_reconnaissance",
        target="example.com",
        action="passive_collection",
        tool_id="subfinder",
        idempotency_key="worker-subfinder-001",
        created_by="worker-test",
        third_party=False,
    )
    raw = b'{"host":"api.example.com","source":"crtsh"}\n'

    async def fake_run(
        self, *, engagement_id, target, third_party, task_id
    ):
        now = datetime.now(UTC)
        return SimpleNamespace(
            process=ProcessResult(
                exit_code=0,
                stdout=raw,
                stderr=b"",
                started_at=now,
                finished_at=now + timedelta(milliseconds=1),
                duration_seconds=0.001,
            ),
            observations=(
                SubdomainObservation(
                    hostname="api.example.com", sources=("crtsh",)
                ),
            ),
            parse_error=None,
            tool_version="2.6.6",
        )

    monkeypatch.setattr(SubfinderExecutionService, "run", fake_run)
    worker = TaskWorker(WorkerConfig(worker_id="worker-subfinder-test"))
    assert asyncio.run(worker.run_once(engagement_id=engagement.engagement_id)) is True

    completed = get_task(task.task_id)
    assert completed is not None and completed.status is TaskStatus.SUCCEEDED
    assert completed.result["observations"] == 1
    assets = list_assets(engagement.engagement_id)
    assert any(
        item["asset"].asset_type == "domain"
        and item["asset"].canonical_value == "api.example.com"
        for item in assets
    )
    artifacts = list_task_artifacts(task.task_id)
    assert any(item["name"].endswith(".jsonl") for item in artifacts)
    assert any(
        item["name"].endswith(".normalized.json") for item in artifacts
    )


def test_worker_executes_dnsx_and_persists_unverified_dns_inventory(monkeypatch) -> None:
    from vre.tools.dnsx import DnsRecordObservation
    from vre.tools.dnsx_execution import DnsxExecutionService

    project = create_project("Worker dnsx")
    engagement = create_engagement(
        project.project_id,
        "DNS inventory",
        operating_mode="automated",
        scope_mode="unscoped",
    )
    task = create_task(
        engagement_id=engagement.engagement_id,
        task_type="external_reconnaissance",
        target="example.com",
        action="low_impact_discovery",
        tool_id="dnsx",
        idempotency_key="worker-dnsx-001",
        created_by="worker-test",
        third_party=False,
    )

    async def fake_run(self, **kwargs):
        now = datetime.now(UTC)
        process = ProcessResult(
            exit_code=0,
            stdout=b'{"host":"example.com","a":["192.0.2.44"]}',
            stderr=b"",
            started_at=now,
            finished_at=now + timedelta(milliseconds=1),
            duration_seconds=0.001,
        )
        return SimpleNamespace(
            process=process,
            observations=(
                DnsRecordObservation(
                    "example.com",
                    a=("192.0.2.44", "192.0.2.45"),
                    aaaa=("2001:db8::44",),
                    cname=("edge.example.net.",),
                    mx=("10 mail.example.com.",),
                    ns=("ns1.example.net.",),
                    txt=("v=spf1 -all",),
                    srv=("srv1.example.net.",),
                    soa=(
                        '{"expire":1209600,"mailbox":"hostmaster.example.net.",'
                        '"minttl":3600,"name":"example.com.","ns":"ns1.example.net.",'
                        '"refresh":7200,"retry":3600,"serial":2026121201}',
                    ),
                    caa=("letsencrypt.org",),
                ),
            ),
            parse_error=None,
            tool_version="1.3.1",
        )

    monkeypatch.setattr(DnsxExecutionService, "run", fake_run)
    worker = TaskWorker(WorkerConfig(worker_id="worker-dnsx-test"))
    assert asyncio.run(worker.run_once(engagement_id=engagement.engagement_id))

    completed = get_task(task.task_id)
    assert completed is not None and completed.status is TaskStatus.SUCCEEDED, (
        completed.error if completed else "task disappeared"
    )
    assets = list_assets(engagement.engagement_id)
    domain_asset = next(
        item["asset"] for item in assets
        if item["asset"].asset_type == "domain"
        and item["asset"].canonical_value == "example.com"
    )
    domain_observations = list_asset_observations(
        domain_asset.asset_id, engagement.engagement_id
    )
    assert domain_observations
    assert domain_observations[-1].source == "dnsx"
    assert domain_observations[-1].confidence == "unverified"
    assert domain_observations[-1].details["record_types"] == {
        "A": ["192.0.2.44", "192.0.2.45"],
        "AAAA": ["2001:db8::44"],
        "CNAME": ["edge.example.net."],
        "MX": ["10 mail.example.com."],
        "NS": ["ns1.example.net."],
        "TXT": ["v=spf1 -all"],
        "SRV": ["srv1.example.net."],
        "SOA": [
            '{"expire":1209600,"mailbox":"hostmaster.example.net.",'
            '"minttl":3600,"name":"example.com.","ns":"ns1.example.net.",'
            '"refresh":7200,"retry":3600,"serial":2026121201}',
        ],
        "CAA": ["letsencrypt.org"],
    }
    relationships = list_asset_relationships(engagement.engagement_id)
    dns_relationships = [
        item for item in relationships
        if item.relationship_type in {
            "resolves_to", "aliases_to", "mail_routes_to", "uses_nameserver"
        }
    ]
    assert len(dns_relationships) == 6
    expected = {
        ("resolves_to", "A", "192.0.2.44", None),
        ("resolves_to", "A", "192.0.2.45", None),
        ("resolves_to", "AAAA", "2001:db8::44", None),
        ("aliases_to", "CNAME", "edge.example.net", None),
        ("mail_routes_to", "MX", "mail.example.com", 10),
        ("uses_nameserver", "NS", "ns1.example.net", None),
    }
    observed = set()
    for relationship in dns_relationships:
        target = next(
            item["asset"] for item in assets
            if item["asset"].asset_id == relationship.target_asset_id
        )
        observed.add((
            relationship.relationship_type,
            relationship.evidence["record_type"],
            relationship.evidence.get("address", relationship.evidence.get("target")),
            relationship.evidence.get("mx_preference"),
        ))
        assert relationship.source_asset_id == domain_asset.asset_id
        assert target.canonical_value in {
            "192.0.2.44", "192.0.2.45", "2001:db8::44",
            "edge.example.net", "mail.example.com", "ns1.example.net",
        }
        assert relationship.evidence["inference"] is False
        assert relationship.source == "dnsx"
        assert relationship.confidence == "unverified"
        assert relationship.evidence["task_id"] == task.task_id
        assert relationship.evidence["tool_version"] == "1.3.1"
        assert relationship.evidence["domain"] == "example.com"
        if relationship.relationship_type == "mail_routes_to":
            assert relationship.evidence["raw_record"] == "10 mail.example.com."
            assert relationship.evidence["mx_preference"] == 10
        if relationship.relationship_type == "aliases_to":
            assert relationship.evidence["raw_record"] == "edge.example.net."
        if relationship.relationship_type == "uses_nameserver":
            assert relationship.evidence["raw_record"] == "ns1.example.net."
    assert observed == expected
    srv_relationships = [
        item for item in relationships if item.relationship_type == "advertises_service"
    ]
    assert len(srv_relationships) == 1
    srv_edge = srv_relationships[0]
    srv_target = next(
        item["asset"] for item in assets
        if item["asset"].asset_id == srv_edge.target_asset_id
    )
    # dnsx exposes the SRV target hostname in this field; the service owner/name
    # is not present in the returned value and must not be fabricated as an asset.
    assert srv_target.canonical_value == "srv1.example.net"
    assert srv_edge.confidence == "unverified"
    assert srv_edge.evidence["inference"] is False
    assert srv_edge.evidence["raw_record"] == "srv1.example.net."
    assert "srv_priority" not in srv_edge.evidence
    assert "srv_weight" not in srv_edge.evidence
    assert "srv_port" not in srv_edge.evidence
    assert srv_edge.evidence["task_id"] == task.task_id
    assert srv_edge.evidence["tool_version"] == "1.3.1"
    artifacts = list_task_artifacts(task.task_id)
    assert {
        item["name"] for item in artifacts
    } >= {
        f"dnsx-{task.task_id}-attempt-1.jsonl",
        f"dnsx-{task.task_id}-attempt-1.normalized.json",
    }



def test_worker_retains_dnsx_artifacts_when_record_parsing_fails(monkeypatch) -> None:
    from vre.tools.dnsx_execution import DnsxExecutionService

    project = create_project("Worker dnsx parse failure")
    engagement = create_engagement(
        project.project_id,
        "DNS inventory parse failure",
        operating_mode="automated",
        scope_mode="unscoped",
    )
    task = create_task(
        engagement_id=engagement.engagement_id,
        task_type="external_reconnaissance",
        target="example.com",
        action="low_impact_discovery",
        tool_id="dnsx",
        idempotency_key="worker-dnsx-parse-failure-001",
        created_by="worker-test",
        third_party=False,
    )

    async def fake_run(self, **kwargs):
        now = datetime.now(UTC)
        return SimpleNamespace(
            process=ProcessResult(
                exit_code=0,
                stdout=b'{"host":"example.com","a":["not-an-ip"]}',
                stderr=b"",
                started_at=now,
                finished_at=now + timedelta(milliseconds=1),
                duration_seconds=0.001,
            ),
            observations=(),
            parse_error="dnsx JSONL line 1 has invalid A address 'not-an-ip'.",
            tool_version="1.3.1",
        )

    monkeypatch.setattr(DnsxExecutionService, "run", fake_run)
    worker = TaskWorker(WorkerConfig(worker_id="worker-dnsx-parse-failure"))
    assert asyncio.run(worker.run_once(engagement_id=engagement.engagement_id))

    failed = get_task(task.task_id)
    assert failed is not None and failed.status is TaskStatus.FAILED
    assert "JSONL parsing failed" in (failed.error or "")
    artifacts = {item["name"] for item in list_task_artifacts(task.task_id)}
    assert artifacts >= {
        f"dnsx-{task.task_id}-attempt-1.jsonl",
        f"dnsx-{task.task_id}-attempt-1.normalized.json",
    }


def test_worker_leaves_unsupported_tool_queued_for_a_future_adapter() -> None:
    project = create_project("Unsupported worker tool")
    engagement = create_engagement(
        project.project_id,
        "Unsupported worker engagement",
        operating_mode="automated",
        scope_mode="unscoped",
        execution_impact_profile="active",
    )
    task = create_task(
        engagement_id=engagement.engagement_id,
        task_type="web_scan",
        target="example.invalid",
        action="active_scanning",
        tool_id="nikto",
        idempotency_key="worker-unsupported-001",
        created_by="worker-test",
        third_party=False,
    )
    worker = TaskWorker(WorkerConfig(worker_id="worker-unsupported-test"))

    assert asyncio.run(worker.run_once(engagement_id=engagement.engagement_id)) is False

    untouched = get_task(task.task_id)
    assert untouched is not None
    assert untouched.status is TaskStatus.QUEUED
    assert untouched.worker_id is None


def test_worker_owned_task_cannot_be_completed_by_another_worker() -> None:
    engagement, task = _queued_nmap_task()
    from vre.storage import claim_next_task

    claimed = claim_next_task(
        worker_id="lease-owner",
        actor="lease-owner",
        engagement_id=engagement.engagement_id,
    )
    assert claimed is not None
    with pytest.raises(ValueError, match="does not own"):
        transition_task_record(
            task.task_id,
            TaskAction.COMPLETE,
            actor="intruder",
            worker_id="intruder",
            expected_attempt=claimed.attempt,
            result={"claimed": True},
        )
    still_running = get_task(task.task_id)
    assert still_running is not None
    assert still_running.status is TaskStatus.RUNNING
    assert still_running.worker_id == "lease-owner"



def test_worker_blocks_queued_task_when_engagement_closes_before_dispatch() -> None:
    engagement, task = _queued_nmap_task()
    set_engagement_status(engagement.engagement_id, "closed")

    claimed = claim_next_task(
        worker_id="worker-closed-engagement",
        actor="worker-closed-engagement",
        engagement_id=engagement.engagement_id,
    )

    assert claimed is None
    blocked = get_task(task.task_id)
    assert blocked is not None
    assert blocked.status is TaskStatus.BLOCKED
    assert "active engagement" in (blocked.error or "")



def test_worker_propagates_persisted_cancellation_to_execution(monkeypatch) -> None:
    engagement, task = _queued_nmap_task()
    started = asyncio.Event()
    cancelled = asyncio.Event()

    async def blocked_run(
        self, *, engagement_id, target, third_party, task_id=None, attempt=1
    ):
        started.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            cancelled.set()
            raise

    monkeypatch.setattr(NmapExecutionService, "run_quick_tcp", blocked_run)
    worker = TaskWorker(
        WorkerConfig(worker_id="worker-cancellation-test", lease_seconds=12)
    )

    async def scenario() -> None:
        running = asyncio.create_task(
            worker.run_once(engagement_id=engagement.engagement_id)
        )
        await asyncio.wait_for(started.wait(), timeout=5)
        await asyncio.to_thread(
            transition_task_record,
            task.task_id,
            TaskAction.CANCEL,
            actor="operator-request",
        )
        await asyncio.wait_for(running, timeout=5)

    asyncio.run(scenario())

    cancelled_task = get_task(task.task_id)
    assert cancelled.is_set()
    assert cancelled_task is not None
    assert cancelled_task.status is TaskStatus.CANCELLED
    assert cancelled_task.worker_id is None



def test_worker_marks_execution_time_scope_denial_as_blocked(monkeypatch) -> None:
    engagement, task = _queued_nmap_task()

    async def denied_run(self, **kwargs):
        raise ExecutionDenied("policy changed before process launch")

    monkeypatch.setattr(NmapExecutionService, "run_quick_tcp", denied_run)
    worker = TaskWorker(WorkerConfig(worker_id="worker-policy-denial"))

    assert asyncio.run(worker.run_once(engagement_id=engagement.engagement_id)) is True

    blocked = get_task(task.task_id)
    assert blocked is not None
    assert blocked.status is TaskStatus.BLOCKED
    assert blocked.worker_id is None
    assert "policy changed" in (blocked.error or "")
    events = list_task_events(task.task_id)
    assert "policy changed" in (events[-1].payload["error"] or "")



def test_worker_poll_loop_drains_active_task_after_stop_signal(monkeypatch) -> None:
    engagement, task = _queued_nmap_task()
    raw_xml = b"<nmaprun />"
    stop_event = asyncio.Event()
    started = asyncio.Event()
    release = asyncio.Event()

    async def fake_run(
        self, *, engagement_id, target, third_party, task_id=None, attempt=1
    ):
        started.set()
        await release.wait()
        return SimpleNamespace(
            process=ProcessResult(
                exit_code=0,
                stdout=raw_xml,
                stderr=b"",
                started_at=datetime.now(UTC),
                finished_at=datetime.now(UTC) + timedelta(milliseconds=1),
                duration_seconds=0.001,
            ),
            parsed=ParseResult(parser="nmap_xml", source_name="worker-loop.xml", services=[]),
            parse_error=None,
            preflight_decision=SimpleNamespace(decision_id=task.scope_decision_id),
            tool_version="7.99",
        )

    monkeypatch.setattr(NmapExecutionService, "run_quick_tcp", fake_run)
    worker = TaskWorker(
        WorkerConfig(worker_id="worker-loop-test", poll_interval_seconds=0.1)
    )

    async def scenario() -> None:
        running = asyncio.create_task(worker.run_forever(stop_event))
        await asyncio.wait_for(started.wait(), timeout=5)
        stop_event.set()
        release.set()
        await asyncio.wait_for(running, timeout=5)

    asyncio.run(scenario())

    completed = get_task(task.task_id)
    assert completed is not None
    assert completed.status is TaskStatus.SUCCEEDED
    assert len(list_task_artifacts(task.task_id)) == 3


def test_worker_blocks_hostname_target_when_dns_resolution_fails(monkeypatch) -> None:
    project = create_project("Hostname scope boundary")
    engagement = create_engagement(
        project.project_id,
        "Hostname scope boundary engagement",
        operating_mode="automated",
        scope_mode="unscoped",
        execution_impact_profile="active",
    )
    task = create_task(
        engagement_id=engagement.engagement_id,
        task_type="network_discovery",
        target="scan.example.test",
        action="active_scanning",
        tool_id="nmap",
        idempotency_key="worker-hostname-target-001",
        created_by="worker-test",
        input_data={"profile": "quick_tcp"},
        third_party=False,
    )
    import socket

    def fail_resolution(*_args, **_kwargs):
        raise socket.gaierror("simulated DNS lookup failure")

    monkeypatch.setattr("vre.tools.execution.socket.getaddrinfo", fail_resolution)
    worker = TaskWorker(WorkerConfig(worker_id="worker-hostname-boundary"))

    assert asyncio.run(worker.run_once(engagement_id=engagement.engagement_id)) is True

    blocked = get_task(task.task_id)
    assert blocked is not None
    assert blocked.status is TaskStatus.BLOCKED
    assert "Could not resolve Nmap target hostname" in (blocked.error or "")
    assert list_task_artifacts(task.task_id) == []



def test_worker_retry_preserves_artifacts_from_each_attempt(monkeypatch) -> None:
    project = create_project("Worker retry artifacts")
    engagement = create_engagement(
        project.project_id,
        "Worker retry artifacts engagement",
        operating_mode="automated",
        scope_mode="unscoped",
        execution_impact_profile="active",
    )
    task = create_task(
        engagement_id=engagement.engagement_id,
        task_type="network_discovery",
        target="198.51.100.121",
        action="active_scanning",
        tool_id="nmap",
        idempotency_key="worker-retry-artifacts-001",
        created_by="worker-test",
        input_data={"profile": "quick_tcp"},
        third_party=False,
    )
    attempts: list[int] = []

    async def fake_run(
        self, *, engagement_id, target, third_party, task_id=None, attempt=1
    ):
        attempts.append(attempt)
        failed = attempt == 1
        return SimpleNamespace(
            process=ProcessResult(
                exit_code=1 if failed else 0,
                stdout=b"<nmaprun />",
                stderr=b"scanner failed" if failed else b"",
                started_at=datetime.now(UTC),
                finished_at=datetime.now(UTC) + timedelta(milliseconds=1),
                duration_seconds=0.001,
            ),
            parsed=None if failed else ParseResult(
                parser="nmap_xml", source_name=f"attempt-{attempt}.xml", services=[]
            ),
            parse_error="Nmap exited with status 1" if failed else None,
            preflight_decision=SimpleNamespace(decision_id=task.scope_decision_id),
            tool_version="7.99",
        )

    monkeypatch.setattr(NmapExecutionService, "run_quick_tcp", fake_run)
    worker = TaskWorker(WorkerConfig(worker_id="worker-retry-artifacts"))

    assert asyncio.run(worker.run_once(engagement_id=engagement.engagement_id)) is True
    failed = get_task(task.task_id)
    assert failed is not None and failed.status is TaskStatus.FAILED

    transition_task_record(
        task.task_id, TaskAction.RETRY, actor="operator",
        retry_acknowledged=True,
        retry_reason="Reviewed partial scanner output and deliberately approved a retry.",
    )
    assert asyncio.run(worker.run_once(engagement_id=engagement.engagement_id)) is True

    completed = get_task(task.task_id)
    assert completed is not None and completed.status is TaskStatus.SUCCEEDED
    assert attempts == [1, 2]
    names = {item["name"] for item in list_task_artifacts(task.task_id)}
    assert f"nmap-{task.task_id}-attempt-1.xml" in names
    assert f"nmap-{task.task_id}-attempt-1.stderr.txt" in names
    assert f"nmap-{task.task_id}-attempt-2.xml" in names
    assert f"nmap-{task.task_id}-attempt-2.normalized.json" in names
    assert f"aptt-report-{task.task_id}-attempt-2.json" in names



def test_worker_saves_scan_report_when_external_enrichment_fails(monkeypatch) -> None:
    engagement, task = _queued_nmap_task()

    async def fake_run(
        self, *, engagement_id, target, third_party, task_id=None, attempt=1
    ):
        now = datetime.now(UTC)
        return SimpleNamespace(
            process=ProcessResult(
                exit_code=0,
                stdout=b"<nmaprun />",
                stderr=b"",
                started_at=now,
                finished_at=now + timedelta(milliseconds=1),
                duration_seconds=0.001,
            ),
            parsed=ParseResult(
                parser="nmap_xml", source_name="nmap-enrichment-failure.xml", services=[]
            ),
            parse_error=None,
            preflight_decision=SimpleNamespace(decision_id=task.scope_decision_id),
            tool_version="7.99",
        )

    def fail_enrichment(_services):
        raise RuntimeError("simulated NVD outage")

    monkeypatch.setattr(NmapExecutionService, "run_quick_tcp", fake_run)
    monkeypatch.setattr("vre.worker.research_services", fail_enrichment)
    worker = TaskWorker(WorkerConfig(worker_id="worker-enrichment-failure"))

    assert asyncio.run(worker.run_once(engagement_id=engagement.engagement_id)) is True

    completed = get_task(task.task_id)
    assert completed is not None
    assert completed.status is TaskStatus.SUCCEEDED
    report = get_report(completed.result["report_id"])
    assert report is not None
    assert any("Service enrichment failed" in item for item in report.warnings)



def test_worker_runs_per_port_service_detection_and_merges_fingerprints(monkeypatch) -> None:
    engagement, task = _queued_nmap_task()
    initial_service = ServiceFingerprint(
        host=task.target,
        port=443,
        protocol="tcp",
        service="https",
        source="nmap_xml",
    )
    enriched_service = ServiceFingerprint(
        host=task.target,
        port=443,
        protocol="tcp",
        service="https",
        product="Example Web Server",
        version="4.2",
        source="nmap_xml",
    )

    async def fake_quick_scan(
        self, *, engagement_id, target, third_party, task_id=None, attempt=1
    ):
        now = datetime.now(UTC)
        return SimpleNamespace(
            process=ProcessResult(
                exit_code=0,
                stdout=b"<nmaprun><host /></nmaprun>",
                stderr=b"",
                started_at=now,
                finished_at=now + timedelta(milliseconds=1),
                duration_seconds=0.001,
            ),
            parsed=ParseResult(
                parser="nmap_xml",
                source_name="initial-discovery.xml",
                services=[initial_service],
            ),
            parse_error=None,
            preflight_decision=SimpleNamespace(decision_id=task.scope_decision_id),
            tool_version="7.99",
        )

    async def fake_service_detection(
        self, *, engagement_id, target, ports, third_party, task_id, attempt=1
    ):
        assert ports == (443,)
        persisted_names = {item["name"] for item in list_task_artifacts(task.task_id)}
        assert f"nmap-{task.task_id}-attempt-1.xml" in persisted_names
        assert f"nmap-{task.task_id}-attempt-1.normalized.json" in persisted_names
        now = datetime.now(UTC)
        return SimpleNamespace(
            process=ProcessResult(
                exit_code=0,
                stdout=b"<nmaprun><host /></nmaprun>",
                stderr=b"",
                started_at=now,
                finished_at=now + timedelta(milliseconds=1),
                duration_seconds=0.001,
            ),
            parsed=ParseResult(
                parser="nmap_xml",
                source_name="service-detection.xml",
                services=[enriched_service],
            ),
            parse_error=None,
            denied_ports=(),
        )

    monkeypatch.setattr(NmapExecutionService, "run_quick_tcp", fake_quick_scan)
    monkeypatch.setattr(
        NmapExecutionService, "run_service_detection", fake_service_detection
    )
    monkeypatch.setattr(
        "vre.worker.research_services",
        lambda services: (
            [
                ServiceResearch(fingerprint=item)
                for item in services
            ],
            [],
            [],
        ),
    )
    worker = TaskWorker(WorkerConfig(worker_id="worker-service-detection"))

    assert asyncio.run(worker.run_once(engagement_id=engagement.engagement_id)) is True

    completed = get_task(task.task_id)
    assert completed is not None and completed.status is TaskStatus.SUCCEEDED, (
        completed.error if completed else "task disappeared"
    )
    report = get_report(completed.result["report_id"])
    assert report is not None
    assert len(report.services) == 1
    assert report.services[0].fingerprint.product == "Example Web Server"
    assert report.services[0].fingerprint.version == "4.2"
    artifact_names = {item["name"] for item in list_task_artifacts(task.task_id)}
    assert (
        f"nmap-service-detection-{task.task_id}-attempt-1.xml" in artifact_names
    )
    assert (
        f"nmap-service-detection-{task.task_id}-attempt-1.normalized.json"
        in artifact_names
    )




def test_worker_combined_tcp_udp_keeps_protocol_specific_service_fingerprints(
    monkeypatch,
) -> None:
    project = create_project("Worker combined protocol fingerprints")
    engagement = create_engagement(
        project.project_id,
        "Combined protocol fingerprint engagement",
        operating_mode="automated",
        scope_mode="unscoped",
        execution_impact_profile="active",
    )
    task = create_task(
        engagement_id=engagement.engagement_id,
        task_type="network_discovery",
        target="198.51.100.93",
        action="active_scanning",
        tool_id="nmap",
        idempotency_key="worker-combined-protocol-fingerprints-001",
        created_by="worker-test",
        input_data={"profile": "tcp_udp", "enrich": False},
        third_party=False,
    )
    tcp = ServiceFingerprint(
        host=task.target, port=53, protocol="tcp", service="domain",
        source="nmap_xml",
    )
    udp = ServiceFingerprint(
        host=task.target, port=53, protocol="udp", service="domain",
        product="Example DNS", version="1.2", source="nmap_xml",
    )
    enriched_tcp = ServiceFingerprint(
        host=task.target, port=53, protocol="tcp", service="domain",
        product="Example DNS over TCP", version="3.4", source="nmap_xml",
    )
    detected_ports = []

    async def fake_profile(
        self, *, engagement_id, target, profile, third_party, task_id=None, attempt=1
    ):
        now = datetime.now(UTC)
        assert profile == "tcp_udp"
        return SimpleNamespace(
            process=ProcessResult(
                exit_code=0, stdout=b"<nmaprun />", stderr=b"",
                started_at=now, finished_at=now + timedelta(milliseconds=1),
                duration_seconds=0.001,
            ),
            parsed=ParseResult(
                parser="nmap_xml", source_name="combined.xml",
                services=[tcp, udp],
            ),
            parse_error=None,
            preflight_decision=SimpleNamespace(decision_id=task.scope_decision_id),
            tool_version="7.99",
        )

    async def fake_service_detection(
        self, *, engagement_id, target, ports, third_party, task_id, attempt=1
    ):
        detected_ports.extend(ports)
        now = datetime.now(UTC)
        return SimpleNamespace(
            process=ProcessResult(
                exit_code=0, stdout=b"<nmaprun />", stderr=b"",
                started_at=now, finished_at=now + timedelta(milliseconds=1),
                duration_seconds=0.001,
            ),
            parsed=ParseResult(
                parser="nmap_xml", source_name="tcp-service-detection.xml",
                services=[enriched_tcp],
            ),
            parse_error=None,
            denied_ports=(),
        )

    monkeypatch.setattr(NmapExecutionService, "run_discovery_profile", fake_profile)
    monkeypatch.setattr(
        NmapExecutionService, "run_service_detection", fake_service_detection
    )
    worker = TaskWorker(WorkerConfig(worker_id="worker-combined-protocol-test"))

    assert asyncio.run(worker.run_once(engagement_id=engagement.engagement_id)) is True

    completed = get_task(task.task_id)
    assert completed is not None and completed.status is TaskStatus.SUCCEEDED
    assert detected_ports == [53]
    report = get_report(completed.result["report_id"])
    assert report is not None
    fingerprints = {
        item.fingerprint.protocol: item.fingerprint for item in report.services
    }
    assert set(fingerprints) == {"tcp", "udp"}
    assert fingerprints["tcp"].product == "Example DNS over TCP"
    assert fingerprints["tcp"].version == "3.4"
    assert fingerprints["udp"].product == "Example DNS"
    assert fingerprints["udp"].version == "1.2"


def test_worker_keeps_discovery_report_when_service_detection_is_denied(monkeypatch) -> None:
    engagement, task = _queued_nmap_task()
    discovered = ServiceFingerprint(
        host=task.target,
        port=8443,
        protocol="tcp",
        service="https",
        source="nmap_xml",
    )

    async def fake_quick_scan(
        self, *, engagement_id, target, third_party, task_id=None, attempt=1
    ):
        now = datetime.now(UTC)
        return SimpleNamespace(
            process=ProcessResult(
                exit_code=0,
                stdout=b"<nmaprun />",
                stderr=b"",
                started_at=now,
                finished_at=now + timedelta(milliseconds=1),
                duration_seconds=0.001,
            ),
            parsed=ParseResult(
                parser="nmap_xml",
                source_name="initial-discovery.xml",
                services=[discovered],
            ),
            parse_error=None,
            preflight_decision=SimpleNamespace(decision_id=task.scope_decision_id),
            tool_version="7.99",
        )

    async def denied_service_detection(self, **kwargs):
        raise ExecutionDenied("port authorization changed before service detection")

    monkeypatch.setattr(NmapExecutionService, "run_quick_tcp", fake_quick_scan)
    monkeypatch.setattr(
        NmapExecutionService, "run_service_detection", denied_service_detection
    )
    monkeypatch.setattr(
        "vre.worker.research_services",
        lambda services: (
            [
                ServiceResearch(fingerprint=item)
                for item in services
            ],
            [],
            [],
        ),
    )
    worker = TaskWorker(WorkerConfig(worker_id="worker-service-detection-denied"))

    assert asyncio.run(worker.run_once(engagement_id=engagement.engagement_id)) is True

    completed = get_task(task.task_id)
    assert completed is not None and completed.status is TaskStatus.SUCCEEDED
    report = get_report(completed.result["report_id"])
    assert report is not None
    assert report.services[0].fingerprint.port == 8443
    assert any(
        "service version detection failed" in warning.lower()
        for warning in report.warnings
    )
    artifact_names = {item["name"] for item in list_task_artifacts(task.task_id)}
    assert f"nmap-{task.task_id}-attempt-1.xml" in artifact_names
    assert f"aptt-report-{task.task_id}-attempt-1.json" in artifact_names



def test_worker_claims_registry_tools_and_first_class_poc_tasks(monkeypatch) -> None:
    from vre.tools.registry import EXECUTABLE_WORKER_TOOL_IDS
    from vre.worker import SUPPORTED_WORKER_TASK_TOOL_IDS

    calls: list[dict[str, object]] = []

    def claim(**kwargs):
        calls.append(kwargs)
        return None

    monkeypatch.setattr("vre.worker.claim_next_task", claim)
    worker = TaskWorker(WorkerConfig(worker_id="worker-capability-contract"))

    assert asyncio.run(worker._claim_next_supported_task()) is None
    assert len(calls) == 1
    assert calls[0]["tool_ids"] == SUPPORTED_WORKER_TASK_TOOL_IDS
    assert set(EXECUTABLE_WORKER_TOOL_IDS).issubset(SUPPORTED_WORKER_TASK_TOOL_IDS)
    assert "poc_operator" in SUPPORTED_WORKER_TASK_TOOL_IDS
    assert "tool_id" not in calls[0]


@pytest.mark.parametrize(
    "tool_ids",
    [(), ("",), ("x" * 129,), tuple(f"tool-{index}" for index in range(65))],
)
def test_worker_tool_filter_rejects_invalid_tool_id_sets(tool_ids) -> None:
    with pytest.raises(ValueError, match="Worker tool IDs"):
        claim_next_task(
            worker_id="worker-invalid-filter",
            actor="worker-invalid-filter",
            tool_ids=tool_ids,
        )


def test_worker_tool_filter_rejects_conflicting_filter_arguments() -> None:
    with pytest.raises(ValueError, match="either tool_id or tool_ids"):
        claim_next_task(
            worker_id="worker-conflicting-filter",
            actor="worker-conflicting-filter",
            tool_id="nmap",
            tool_ids=("nmap",),
        )


def test_worker_retries_queue_selection_after_concurrent_claim(monkeypatch) -> None:
    project = create_project("Worker concurrent queue claim")
    engagement = create_engagement(
        project.project_id,
        "Worker concurrent queue claim engagement",
        operating_mode="automated",
        scope_mode="unscoped",
        execution_impact_profile="active",
    )

    def make_task(key: str, target: str):
        return create_task(
            engagement_id=engagement.engagement_id,
            task_type="network_discovery",
            target=target,
            action="active_scanning",
            tool_id="nmap",
            idempotency_key=key,
            created_by="worker-test",
            input_data={"profile": "quick_tcp"},
            third_party=False,
        )

    concurrently_claimed = make_task("worker-race-first", "198.51.100.60")
    next_candidate = make_task("worker-race-second", "198.51.100.61")
    from vre.storage import transition_task_record as apply_transition

    def simulate_other_worker_winning(task_id, action, **kwargs):
        if task_id == concurrently_claimed.task_id and action is TaskAction.DISPATCH:
            apply_transition(task_id, action, **kwargs)
            raise ValueError("Only queued tasks can be dispatched.")
        return apply_transition(task_id, action, **kwargs)

    monkeypatch.setattr(
        "vre.storage.transition_task_record", simulate_other_worker_winning
    )
    claimed = claim_next_task(
        worker_id="worker-after-concurrent-claim",
        actor="worker-after-concurrent-claim",
        tool_ids=("nmap",),
    )

    assert claimed is not None
    assert claimed.task_id == next_candidate.task_id
    assert get_task(concurrently_claimed.task_id).status is TaskStatus.RUNNING
    assert get_task(next_candidate.task_id).status is TaskStatus.RUNNING


def test_worker_skips_oldest_task_blocked_by_dispatch_revalidation(monkeypatch) -> None:
    project = create_project("Worker dispatch revalidation queue")
    engagement = create_engagement(
        project.project_id,
        "Worker dispatch revalidation engagement",
        operating_mode="automated",
        scope_mode="unscoped",
        execution_impact_profile="active",
    )

    def make_task(key: str, target: str):
        return create_task(
            engagement_id=engagement.engagement_id,
            task_type="network_discovery",
            target=target,
            action="active_scanning",
            tool_id="nmap",
            idempotency_key=key,
            created_by="worker-test",
            input_data={"profile": "quick_tcp"},
            third_party=False,
        )

    blocked_candidate = make_task("worker-dispatch-stale-first", "198.51.100.50")
    eligible_candidate = make_task("worker-dispatch-eligible-second", "198.51.100.51")
    from vre.storage import transition_task_record as apply_transition

    def reject_stale_dispatch(task_id, action, **kwargs):
        if task_id == blocked_candidate.task_id and action is TaskAction.DISPATCH:
            raise ValueError("simulated dispatch-time Scope denial")
        return apply_transition(task_id, action, **kwargs)

    monkeypatch.setattr("vre.storage.transition_task_record", reject_stale_dispatch)
    claimed = claim_next_task(
        worker_id="worker-dispatch-revalidation",
        actor="worker-dispatch-revalidation",
        tool_ids=("nmap",),
    )

    assert claimed is not None
    assert claimed.task_id == eligible_candidate.task_id
    assert get_task(blocked_candidate.task_id).status is TaskStatus.BLOCKED
    assert get_task(eligible_candidate.task_id).status is TaskStatus.RUNNING


def test_worker_claims_higher_priority_before_older_queued_task() -> None:
    project = create_project("Worker priority queue")
    engagement = create_engagement(
        project.project_id,
        "Worker priority queue engagement",
        operating_mode="automated",
        scope_mode="unscoped",
        execution_impact_profile="active",
    )
    older_low_priority = create_task(
        engagement_id=engagement.engagement_id,
        task_type="network_discovery",
        target="198.51.100.70",
        action="active_scanning",
        tool_id="nmap",
        idempotency_key="worker-priority-low",
        created_by="worker-test",
        input_data={"profile": "quick_tcp"},
        priority=20,
        third_party=False,
    )
    newer_high_priority = create_task(
        engagement_id=engagement.engagement_id,
        task_type="network_discovery",
        target="198.51.100.71",
        action="active_scanning",
        tool_id="nmap",
        idempotency_key="worker-priority-high",
        created_by="worker-test",
        input_data={"profile": "quick_tcp"},
        priority=90,
        third_party=False,
    )

    claimed = claim_next_task(
        worker_id="worker-priority-queue",
        actor="worker-priority-queue",
        tool_ids=("nmap",),
    )

    assert claimed is not None
    assert claimed.task_id == newer_high_priority.task_id
    assert claimed.priority == 90
    assert get_task(older_low_priority.task_id).status is TaskStatus.QUEUED


def test_worker_claims_globally_oldest_task_across_supported_adapters() -> None:
    from vre.storage import get_task

    project = create_project("Worker fair queue")
    engagement = create_engagement(
        project.project_id,
        "Worker fair queue engagement",
        operating_mode="automated",
        scope_mode="unscoped",
        execution_impact_profile="active",
    )
    oldest_httpx = create_task(
        engagement_id=engagement.engagement_id,
        task_type="web_discovery",
        target="https://198.51.100.40/",
        action="low_impact_discovery",
        tool_id="httpx",
        idempotency_key="worker-fair-httpx-first",
        created_by="worker-test",
        third_party=False,
    )
    newer_nmap = create_task(
        engagement_id=engagement.engagement_id,
        task_type="network_discovery",
        target="198.51.100.41",
        action="active_scanning",
        tool_id="nmap",
        idempotency_key="worker-fair-nmap-second",
        created_by="worker-test",
        input_data={"profile": "quick_tcp"},
        third_party=False,
    )

    worker = TaskWorker(WorkerConfig(worker_id="worker-fair-queue"))
    claimed = asyncio.run(worker._claim_next_supported_task(
        engagement_id=engagement.engagement_id
    ))

    assert claimed is not None
    assert claimed.task_id == oldest_httpx.task_id
    assert claimed.tool_id == "httpx"
    assert get_task(newer_nmap.task_id).status is TaskStatus.QUEUED


def test_worker_executes_httpx_and_persists_unverified_url_observations(monkeypatch) -> None:
    from vre.tools.httpx import HttpxObservation
    from vre.tools.httpx_execution import HttpxExecutionService

    project = create_project("Worker HTTPX")
    engagement = create_engagement(
        project.project_id,
        "Low-impact HTTP service discovery",
        operating_mode="automated",
        scope_mode="unscoped",
    )
    target = "https://192.0.2.20/"
    task = create_task(
        engagement_id=engagement.engagement_id,
        task_type="web_discovery",
        target=target,
        action="low_impact_discovery",
        tool_id="httpx",
        idempotency_key="worker-httpx-001",
        created_by="worker-test",
        third_party=False,
    )
    raw = (
        b'{"url":"https://192.0.2.20/","status_code":200,"host_ip":"192.0.2.20"}\n'
        b'{"url":"https://192.0.2.20/","status_code":301,"host_ip":"192.0.2.20"}\n'
        b'{"url":"https://192.0.2.20/","status_code":204,"host_ip":"2001:db8::20"}\n'
    )

    async def fake_run(
        self, *, engagement_id, target, third_party, task_id
    ):
        now = datetime.now(UTC)
        return SimpleNamespace(
            process=ProcessResult(
                exit_code=0,
                stdout=raw,
                stderr=b"",
                started_at=now,
                finished_at=now + timedelta(milliseconds=1),
                duration_seconds=0.001,
            ),
            observations=(
                HttpxObservation(
                    url=target,
                    host_ip="192.0.2.20",
                    status_code=200,
                    title="Example",
                    webserver="test-server",
                    content_type="text/html",
                    technologies=("Python",),
                ),
                HttpxObservation(
                    url=target,
                    host_ip="192.0.2.20",
                    status_code=301,
                    title="Example redirect",
                    webserver="test-server",
                    content_type="text/html",
                    technologies=("Python",),
                ),
                HttpxObservation(
                    url=target,
                    host_ip="2001:db8::20",
                    status_code=204,
                    title="Example IPv6",
                    webserver="test-server",
                    content_type="text/html",
                    technologies=("Python",),
                ),
            ),
            parse_error=None,
            tool_version="1.6.0",
        )

    monkeypatch.setattr(HttpxExecutionService, "run", fake_run)
    worker = TaskWorker(WorkerConfig(worker_id="worker-httpx-test"))
    assert asyncio.run(worker.run_once(engagement_id=engagement.engagement_id)) is True

    completed = get_task(task.task_id)
    assert completed is not None and completed.status is TaskStatus.SUCCEEDED
    assert completed.result["observations"] == 3
    assert completed.result["asset_relationships"] == 2
    assets = list_assets(engagement.engagement_id)
    url_asset = next(
        item["asset"] for item in assets
        if item["asset"].asset_type == "url"
        and item["asset"].canonical_value == target
    )
    observations = list_asset_observations(url_asset.asset_id, engagement.engagement_id)
    assert {
        (item.details["host_ip"], item.details["status_code"])
        for item in observations
    } == {("192.0.2.20", 200), ("192.0.2.20", 301), ("2001:db8::20", 204)}
    ip_assets = {
        item["asset"].canonical_value: item["asset"]
        for item in assets if item["asset"].asset_type == "ip_address"
    }
    assert set(ip_assets) == {"192.0.2.20", "2001:db8::20"}
    relationships = list_asset_relationships(engagement.engagement_id)
    assert len(relationships) == 2
    assert {
        (
            next(
                name for name, asset in ip_assets.items()
                if asset.asset_id == rel.source_asset_id
            ),
            rel.target_asset_id,
            rel.relationship_type,
            rel.confidence,
            rel.evidence["inference"],
        )
        for rel in relationships
    } == {
        ("192.0.2.20", url_asset.asset_id, "serves_application", "unverified", False),
        ("2001:db8::20", url_asset.asset_id, "serves_application", "unverified", False),
    }
    artifacts = list_task_artifacts(task.task_id)
    assert {
        item["name"] for item in artifacts
    } >= {
        f"httpx-{task.task_id}-attempt-1.jsonl",
        f"httpx-{task.task_id}-attempt-1.normalized.json",
    }



def test_expired_worker_lease_event_snapshots_persisted_artifacts() -> None:
    from vre import storage
    from vre.storage import (
        claim_next_task,
        recover_expired_task_leases,
        save_task_artifact,
    )
    from vre.worker import save_task_artifact as save_worker_task_artifact

    engagement, task = _queued_nmap_task()
    claimed = claim_next_task(
        worker_id="lease-recovery-worker",
        actor="lease-recovery-worker",
        engagement_id=engagement.engagement_id,
    )
    assert claimed is not None
    artifact = save_task_artifact(
        task.task_id,
        name="partial-output.xml",
        media_type="application/xml",
        content=b"<nmaprun />",
        actor="lease-recovery-worker",
    )
    expired_at = (datetime.now(UTC) - timedelta(minutes=1)).isoformat()
    with storage._connect() as connection:
        connection.execute(
            "UPDATE tasks SET lease_expires_at = ? WHERE task_id = ?",
            (expired_at, task.task_id),
        )

    recovered = recover_expired_task_leases(actor="recovery-test")

    assert recovered == [task.task_id]
    failed = get_task(task.task_id)
    assert failed is not None
    assert failed.status is TaskStatus.FAILED
    assert failed.worker_id is None
    event = list_task_events(task.task_id)[-1]
    assert event.event_type == "lease_expired"
    assert event.payload["automatic_retry"] is False
    assert event.payload["outcome"] == "uncertain"
    assert event.payload["artifact_count"] == 1
    assert event.payload["artifacts"] == [
        {
            "artifact_id": artifact["artifact_id"],
            "name": "partial-output.xml",
            "attempt": 1,
            "media_type": "application/xml",
            "sha256": artifact["sha256"],
            "size_bytes": len(b"<nmaprun />"),
            "created_at": artifact["created_at"].isoformat(),
        }
    ]
    with pytest.raises(ValueError, match="actively leased"):
        save_task_artifact(
            task.task_id,
            name="late-output.xml",
            media_type="application/xml",
            content=b"<late />",
            actor="lease-recovery-worker",
            expected_attempt=claimed.attempt,
            require_active_lease=True,
        )
    assert [item["name"] for item in list_task_artifacts(task.task_id)] == [
        "partial-output.xml"
    ]
    with pytest.raises(ValueError, match="actively leased"):
        save_worker_task_artifact(
            task.task_id,
            name="late-output.xml",
            media_type="application/xml",
            content=b"<late />",
            actor="lease-recovery-worker",
            expected_attempt=claimed.attempt,
        )
    assert [item["name"] for item in list_task_artifacts(task.task_id)] == [
        "partial-output.xml"
    ]

def test_worker_executes_nuclei_and_persists_canonical_engagement_findings(monkeypatch) -> None:
    from vre.tools.nuclei_execution import NucleiExecutionService

    project = create_project("Worker Nuclei integration")
    engagement = create_engagement(
        project.project_id,
        "Nuclei vulnerability assessment",
        operating_mode="automated",
        scope_mode="unscoped",
        execution_impact_profile="active",
    )
    task = create_task(
        engagement_id=engagement.engagement_id,
        task_type="vulnerability_scanning",
        target="https://example.com",
        action="active_scanning",
        tool_id="nuclei",
        idempotency_key="worker-nuclei-integration-001",
        created_by="worker-test",
        input_data={"profile": "bounded_default"},
        third_party=False,
    )
    raw = (
        b'{"template-id":"exposed-admin-panel","matched-at":"https://example.com/admin",'
        b'"host":"example.com","ip":"192.0.2.44",'
        b'"info":{"name":"Exposed admin panel","severity":"high",'
        b'"description":"An administrative interface is publicly reachable.",'
        b'"classification":{"cve-id":["CVE-2025-12345"],"cwe-id":["CWE-200"]}}}\n'
    )

    async def fake_run(
        self, *, engagement_id, target, third_party, task_id
    ):
        assert engagement_id == engagement.engagement_id
        assert target == "https://example.com"
        assert third_party is False
        assert task_id == task.task_id
        now = datetime.now(UTC)
        return SimpleNamespace(
            process=ProcessResult(
                exit_code=0,
                stdout=raw,
                stderr=b"",
                started_at=now,
                finished_at=now + timedelta(milliseconds=10),
                duration_seconds=0.01,
            ),
            tool_version="3.11.1",
        )

    monkeypatch.setattr(NucleiExecutionService, "run", fake_run)
    worker = TaskWorker(WorkerConfig(worker_id="worker-nuclei-integration"))

    assert asyncio.run(worker.run_once(engagement_id=engagement.engagement_id)) is True

    completed = get_task(task.task_id)
    assert completed is not None
    assert completed.status is TaskStatus.SUCCEEDED
    assert completed.result["tool_id"] == "nuclei"
    report = get_report(completed.result["report_id"])
    assert report is not None
    assert report.parser == "nuclei_json"
    report_source = get_engagement_report_source(
        engagement.engagement_id, completed.result["report_id"]
    )
    assert report_source is not None
    assert report_source["content"] == raw
    assert report.origin_task_id == task.task_id
    assert len(report.findings) == 1
    finding = report.findings[0]
    assert finding.source == "nuclei"
    assert finding.host == "example.com"
    assert finding.matched_at == "https://example.com/admin"
    assert finding.cve_ids == ["CVE-2025-12345"]
    assert finding.cwe_ids == ["CWE-200"]
    canonical = get_engagement_findings(engagement.engagement_id)
    assert len(canonical) == 1
    assert canonical[0].finding.title == "Exposed admin panel"
    assert canonical[0].status == "new"
    assert canonical[0].occurrence_count == 1
    inventory = list_assets(engagement.engagement_id)
    assets = {item["asset"].asset_type: item["asset"] for item in inventory}
    assert set(assets) == {"hostname", "ip_address", "url"}
    assert assets["hostname"].canonical_value == "example.com"
    assert assets["ip_address"].canonical_value == "192.0.2.44"
    assert assets["url"].canonical_value == "https://example.com/admin"
    observations = list_asset_observations(
        assets["url"].asset_id, engagement.engagement_id
    )
    assert len(observations) == 1
    assert observations[0].source == "nuclei"
    assert observations[0].confidence == "unverified"
    relationships = list_asset_relationships(engagement.engagement_id)
    assert {item.relationship_type for item in relationships} == {
        "hosts_service", "resolves_to"
    }
    assert all(item.confidence == "unverified" for item in relationships)
    assert completed.result["assets_observed"] == 3
    assert completed.result["asset_relationships"] == 2
    artifacts = list_task_artifacts(task.task_id)
    assert {
        item["name"] for item in artifacts
    } >= {
        f"nuclei-{task.task_id}-attempt-1.jsonl",
        f"nuclei-{task.task_id}-attempt-1.normalized.json",
        f"aptt-report-{task.task_id}-attempt-1.json",
    }


def test_worker_correlates_nmap_dnsx_and_httpx_through_shared_ip_asset(monkeypatch) -> None:
    from vre.core.models import HostFingerprint
    from vre.tools.dnsx import DnsRecordObservation
    from vre.tools.dnsx_execution import DnsxExecutionService
    from vre.tools.httpx import HttpxObservation
    from vre.tools.httpx_execution import HttpxExecutionService

    project = create_project("Cross-tool asset correlation")
    engagement = create_engagement(
        project.project_id,
        "Shared network and web inventory",
        operating_mode="automated",
        scope_mode="unscoped",
        execution_impact_profile="active",
    )
    address = "192.0.2.90"
    nmap_task = create_task(
        engagement_id=engagement.engagement_id,
        task_type="network_discovery",
        target=address,
        action="active_scanning",
        tool_id="nmap",
        idempotency_key="cross-tool-nmap-001",
        created_by="worker-test",
        input_data={"profile": "quick_tcp", "enrich": False},
        third_party=False,
    )
    create_task(
        engagement_id=engagement.engagement_id,
        task_type="web_discovery",
        target="https://example.com",
        action="low_impact_discovery",
        tool_id="httpx",
        idempotency_key="cross-tool-httpx-001",
        created_by="worker-test",
        third_party=False,
    )
    create_task(
        engagement_id=engagement.engagement_id,
        task_type="external_reconnaissance",
        target="example.com",
        action="low_impact_discovery",
        tool_id="dnsx",
        idempotency_key="cross-tool-dnsx-001",
        created_by="worker-test",
        third_party=False,
    )

    async def fake_nmap(
        self, *, engagement_id, target, third_party, task_id=None, attempt=1
    ):
        now = datetime.now(UTC)
        return SimpleNamespace(
            process=ProcessResult(
                exit_code=0,
                stdout=b"<nmaprun />",
                stderr=b"",
                started_at=now,
                finished_at=now + timedelta(milliseconds=1),
                duration_seconds=0.001,
            ),
            parsed=ParseResult(
                parser="nmap_xml",
                source_name="cross-tool.xml",
                hosts=[HostFingerprint(address=address, status="up")],
                services=[
                    ServiceFingerprint(
                        host=address,
                        port=443,
                        protocol="tcp",
                        service="https",
                        state="open",
                        source="nmap_xml",
                    )
                ],
            ),
            parse_error=None,
            preflight_decision=SimpleNamespace(
                decision_id=nmap_task.scope_decision_id
            ),
            tool_version="7.99",
        )

    async def fake_service_detection(self, **kwargs):
        return None

    async def fake_httpx(
        self, *, engagement_id, target, third_party, task_id
    ):
        now = datetime.now(UTC)
        return SimpleNamespace(
            process=ProcessResult(
                exit_code=0,
                stdout=(
                    b'{"url":"https://example.com/","status_code":200,'
                    b'"host_ip":"192.0.2.90"}\n'
                ),
                stderr=b"",
                started_at=now,
                finished_at=now + timedelta(milliseconds=1),
                duration_seconds=0.001,
            ),
            observations=(
                HttpxObservation(
                    url="https://example.com/",
                    host_ip=address,
                    status_code=200,
                    title="Example",
                    webserver="test-server",
                    content_type="text/html",
                    technologies=(),
                ),
            ),
            parse_error=None,
            tool_version="1.6.0",
        )

    async def fake_dnsx(self, **kwargs):
        now = datetime.now(UTC)
        return SimpleNamespace(
            process=ProcessResult(
                exit_code=0,
                stdout=(
                    b'{"host":"example.com","a":["192.0.2.90"]}\n'
                ),
                stderr=b"",
                started_at=now,
                finished_at=now + timedelta(milliseconds=1),
                duration_seconds=0.001,
            ),
            observations=(
                DnsRecordObservation(domain="example.com", a=(address,)),
            ),
            parse_error=None,
            tool_version="1.3.1",
        )

    monkeypatch.setattr(NmapExecutionService, "run_quick_tcp", fake_nmap)
    monkeypatch.setattr(
        NmapExecutionService, "run_service_detection", fake_service_detection
    )
    monkeypatch.setattr(HttpxExecutionService, "run", fake_httpx)
    monkeypatch.setattr(DnsxExecutionService, "run", fake_dnsx)
    worker = TaskWorker(WorkerConfig(worker_id="cross-tool-inventory-worker"))

    assert asyncio.run(worker.run_once(engagement_id=engagement.engagement_id))
    assert asyncio.run(worker.run_once(engagement_id=engagement.engagement_id))
    assert asyncio.run(worker.run_once(engagement_id=engagement.engagement_id))

    inventory = list_assets(engagement.engagement_id)
    assets = {
        (item["asset"].asset_type, item["asset"].canonical_value): item["asset"]
        for item in inventory
    }
    ip_asset = assets[("ip_address", address)]
    assert {
        ("domain", "example.com"),
        ("url", "https://example.com/"),
        ("network_service", f"tcp://{address}:443"),
    } <= set(assets)
    ip_observations = list_asset_observations(
        ip_asset.asset_id, engagement.engagement_id
    )
    assert {item.source for item in ip_observations} == {
        "nmap", "nmap_xml", "httpx", "dnsx"
    }
    assert len(ip_observations) == 4

    relationships = list_asset_relationships(engagement.engagement_id)
    assert {
        (item.relationship_type, item.source, item.confidence)
        for item in relationships
    } == {
        ("hosts_service", "nmap", "unverified"),
        ("serves_application", "httpx", "unverified"),
        ("resolves_to", "dnsx", "unverified"),
    }
    assert all(item.evidence["inference"] is False for item in relationships)

    from vre.core.attack_graph import build_attack_graph_projection

    projection = build_attack_graph_projection(
        engagement.engagement_id,
        assets=inventory,
        relationships=relationships,
        evidence_records=[],
        claims=[],
        evaluations=[],
    )
    assert projection.counts["nodes"] == len(inventory)
    assert projection.counts["edges"] == 3
    assert {edge.state for edge in projection.edges} == {"observed"}


def test_worker_refreshes_core_candidates_only_after_successful_task_completion(
    monkeypatch,
):
    from vre.core import operation_feedback

    engagement, task = _queued_nmap_task()
    calls = []

    async def fake_execute(_task):
        return {"tool_id": "nmap", "report_id": 17}

    def refresh(task_id, *, actor):
        calls.append((task_id, actor))

    monkeypatch.setattr(
        operation_feedback, "refresh_core_operation_candidates_after_task", refresh
    )
    worker = TaskWorker(WorkerConfig(worker_id="worker-feedback-test"))
    monkeypatch.setattr(worker, "_execute_supported_task", fake_execute)

    assert asyncio.run(worker.run_once(engagement_id=engagement.engagement_id))
    completed = get_task(task.task_id)
    assert completed is not None and completed.status is TaskStatus.SUCCEEDED
    assert calls == [(task.task_id, "worker-feedback-test")]

def test_worker_persists_partial_stdout_and_stderr_before_task_finalization(monkeypatch) -> None:
    from types import SimpleNamespace

    from vre.worker import TaskWorker, WorkerConfig

    captured = []
    monkeypatch.setattr(
        "vre.worker.save_task_artifact",
        lambda task_id, **kwargs: captured.append((task_id, kwargs)),
    )
    task = SimpleNamespace(
        tool_id="nmap",
        task_id="12345678-1234-5678-1234-567812345678",
        attempt=2,
    )
    class PartialFailure(RuntimeError):
        partial_result: SimpleNamespace

    failure = PartialFailure("Nmap timed out")
    failure.partial_result = SimpleNamespace(
        stdout=b"partial Nmap XML",
        stderr=b"WARNING: partial diagnostic",
    )
    worker = TaskWorker(WorkerConfig(worker_id="partial-output-test"))

    asyncio.run(worker._persist_partial_process_output(task, failure))

    assert len(captured) == 2
    assert captured[0][1]["content"] == b"partial Nmap XML"
    assert captured[0][1]["name"].endswith(".partial.stdout.txt")
    assert captured[1][1]["content"] == b"WARNING: partial diagnostic"
    assert captured[1][1]["name"].endswith(".partial.stderr.txt")
    assert all(item[1]["expected_attempt"] == 2 for item in captured)

def test_reported_nmap_timeout_for_192_168_1_103_keeps_partial_artifacts(monkeypatch) -> None:
    project = create_project("Nmap timeout reproduction")
    engagement = create_engagement(
        project.project_id,
        "Nmap timeout reproduction",
        operating_mode="automated",
        scope_mode="unscoped",
        execution_impact_profile="active",
    )
    task = create_task(
        engagement_id=engagement.engagement_id,
        task_type="network_discovery",
        target="192.168.1.103",
        action="active_scanning",
        tool_id="nmap",
        idempotency_key="nmap-timeout-192-168-1-103",
        created_by="worker-test",
        input_data={"profile": "quick_tcp"},
        third_party=False,
    )
    now = datetime.now(UTC)
    partial = ProcessResult(
        exit_code=-1,
        stdout=b"<nmaprun><host><status state='up'/></host>",
        stderr=b"WARNING: scan did not complete before timeout",
        started_at=now,
        finished_at=now + timedelta(seconds=180),
        duration_seconds=180,
        timed_out=True,
    )

    async def timeout_after_sixty_seconds(self, **kwargs):
        assert self._limits.timeout_seconds == 180
        raise ExecutionTimedOut(
            "Process exceeded 180 seconds.",
            partial_result=partial,
        )

    monkeypatch.setattr(
        NmapExecutionService, "run_quick_tcp", timeout_after_sixty_seconds
    )
    worker = TaskWorker(WorkerConfig(worker_id="nmap-timeout-reproduction"))

    assert asyncio.run(worker.run_once(engagement_id=engagement.engagement_id))
    failed = get_task(task.task_id)
    assert failed is not None and failed.status is TaskStatus.FAILED
    artifacts = list_task_artifacts(task.task_id)
    assert {item["name"] for item in artifacts} == {
        f"nmap-{task.task_id}-attempt-1.partial.stdout.txt",
        f"nmap-{task.task_id}-attempt-1.partial.stderr.txt",
    }

def test_worker_redacts_partial_poc_output_before_persisting_artifacts(monkeypatch) -> None:
    from types import SimpleNamespace

    from vre.worker import TaskWorker, WorkerConfig

    captured = []

    def save_artifact(task_id, **kwargs):
        captured.append((task_id, kwargs))

    monkeypatch.setattr("vre.worker.save_task_artifact", save_artifact)
    worker = TaskWorker(WorkerConfig(worker_id="worker-poc-redaction"))
    task = SimpleNamespace(
        tool_id="poc_operator", task_id="task-poc-redaction", attempt=2
    )
    error = RuntimeError("cancelled")
    error.partial_result = SimpleNamespace(
        stdout=b"Authorization: Bearer partial-secret-value\n",
        stderr=b'{"token":"stderr-secret-value"}\n',
    )
    asyncio.run(worker._persist_partial_process_output(task, error))

    assert len(captured) == 2
    contents = [kwargs["content"] for _, kwargs in captured]
    assert b"partial-secret-value" not in contents[0]
    assert b"stderr-secret-value" not in contents[1]
    assert b"[REDACTED]" in contents[0]
    assert b"[REDACTED]" in contents[1]


def test_worker_retains_partial_output_after_expired_lease_recovery(monkeypatch) -> None:
    from vre import storage
    from vre.tools.adapter import ExecutionCancelled

    engagement, task = _queued_nmap_task()
    started = asyncio.Event()
    now = datetime.now(UTC)
    partial = ProcessResult(
        exit_code=-1,
        stdout=b"<nmaprun><host><status state='up'/></host>",
        stderr=b"WARNING: partial output before lease recovery",
        started_at=now,
        finished_at=now + timedelta(seconds=1),
        duration_seconds=1,
        timed_out=True,
    )

    async def blocked_nmap(self, **kwargs):
        started.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError as exc:
            raise ExecutionCancelled(
                "Worker lease was lost.",
                partial_result=partial,
            ) from exc

    async def expire_lease(self, task_id, expected_attempt, execution):
        await started.wait()
        expired_at = (datetime.now(UTC) - timedelta(seconds=1)).isoformat()
        with storage._connect() as connection:
            connection.execute(
                "UPDATE tasks SET lease_expires_at = ? WHERE task_id = ?",
                (expired_at, task_id),
            )
        recovered = await asyncio.to_thread(
            storage.recover_expired_task_leases,
            actor="lease-recovery-test",
        )
        assert recovered == [task_id]
        return "lease_lost"

    monkeypatch.setattr(NmapExecutionService, "run_quick_tcp", blocked_nmap)
    monkeypatch.setattr(TaskWorker, "_monitor_lease", expire_lease)
    worker = TaskWorker(WorkerConfig(worker_id="lease-partial-output-test"))

    assert asyncio.run(worker.run_once(engagement_id=engagement.engagement_id))

    failed = get_task(task.task_id)
    assert failed is not None and failed.status is TaskStatus.FAILED
    artifacts = list_task_artifacts(task.task_id)
    assert {item["name"] for item in artifacts} == {
        f"nmap-{task.task_id}-attempt-1.partial.stdout.txt",
        f"nmap-{task.task_id}-attempt-1.partial.stderr.txt",
    }
    by_name = {item["name"]: item for item in artifacts}
    stdout = get_task_artifact(task.task_id, by_name[
        f"nmap-{task.task_id}-attempt-1.partial.stdout.txt"
    ]["artifact_id"])
    stderr = get_task_artifact(task.task_id, by_name[
        f"nmap-{task.task_id}-attempt-1.partial.stderr.txt"
    ]["artifact_id"])
    assert stdout is not None and stdout["content"] == partial.stdout
    assert stderr is not None and stderr["content"] == partial.stderr
    event_types = [event.event_type for event in list_task_events(task.task_id)]
    assert event_types.count("late_partial_artifact_saved") == 2

    with pytest.raises(ValueError, match="expired task lease"):
        storage.save_task_artifact(
            task.task_id,
            name="stale-worker.txt",
            media_type="text/plain",
            content=b"must not be attached",
            actor="different-worker",
            expected_attempt=1,
            allow_expired_lease=True,
        )



def test_worker_uses_saved_nmap_profile_when_task_does_not_override_it(
    monkeypatch, tmp_path
):
    from vre.application.tool_profiles import ToolOptionProfileStore
    from vre.tools.registry import create_default_tool_registry

    monkeypatch.setenv("APTT_TOOL_PROFILES_FILE", str(tmp_path / "profiles.json"))
    capability = create_default_tool_registry().get("nmap")
    assert capability is not None
    ToolOptionProfileStore().save_profile(capability, {"profile": "top_udp"})

    project = create_project("Worker saved Nmap profile")
    engagement = create_engagement(
        project.project_id,
        "Worker saved profile engagement",
        operating_mode="automated",
        scope_mode="unscoped",
        execution_impact_profile="active",
    )
    task = create_task(
        engagement_id=engagement.engagement_id,
        task_type="network_discovery",
        target="198.51.100.93",
        action="active_scanning",
        tool_id="nmap",
        idempotency_key="worker-saved-nmap-profile-001",
        created_by="worker-test",
        input_data={"enrich": False},
        third_party=False,
    )
    selected_profiles = []

    async def fake_profile(
        self, *, engagement_id, target, profile, third_party, task_id=None, attempt=1,
        **_options,
    ):
        selected_profiles.append(profile)
        now = datetime.now(UTC)
        return SimpleNamespace(
            process=ProcessResult(
                exit_code=0,
                stdout=b"<nmaprun />",
                stderr=b"",
                started_at=now,
                finished_at=now + timedelta(milliseconds=1),
                duration_seconds=0.001,
            ),
            parsed=ParseResult(parser="nmap_xml", source_name="saved-profile.xml", services=[]),
            parse_error=None,
            preflight_decision=SimpleNamespace(decision_id=task.scope_decision_id),
            tool_version="7.99",
        )

    monkeypatch.setattr(NmapExecutionService, "run_discovery_profile", fake_profile)
    worker = TaskWorker(WorkerConfig(worker_id="worker-saved-nmap-profile-test"))
    assert asyncio.run(worker.run_once(engagement_id=engagement.engagement_id)) is True

    completed = get_task(task.task_id)
    assert completed is not None and completed.status is TaskStatus.SUCCEEDED
    assert selected_profiles == ["top_udp"]


def _queued_worker_poc_attempt(*, source_code: str = "print('queued')"):
    from vre.core.models import Finding, ResearchReport
    from vre.storage import get_engagement_findings, save_report

    project = create_project("Queued Worker PoC")
    engagement = create_engagement(
        project.project_id, "Queued Worker PoC", operating_mode="manual",
        scope_mode="unscoped", execution_impact_profile="intrusive",
    )
    save_report(ResearchReport(
        engagement_id=engagement.engagement_id, parser="nuclei_jsonl",
        services=[], findings=[Finding(
            source="nuclei", title="Queued Worker finding",
            host="queued-worker-target.example.test",
            matched_at="https://queued-worker-target.example.test/check",
        )], vulnerabilities=[],
    ))
    finding = get_engagement_findings(engagement.engagement_id)[0]
    poc = create_poc(
        title="Queued diagnostic", purpose="Exercise Worker lease recovery.",
        origin="user_authored", poc_type="diagnostic", language="python",
        source_code=source_code, author="worker-test",
        engagement_id=engagement.engagement_id, finding_id=finding.finding_id,
    )
    attempt = start_poc_execution_attempt(
        poc.poc_id, actor="worker-test", idempotency_key=f"worker-lease-{uuid4()}",
        risk_acknowledged=True, acknowledgement_reason="Explicit queued test run.",
        execution_mode="worker_queued", timeout_seconds=15,
    )
    return engagement, attempt


def test_expired_worker_lease_marks_poc_attempt_inconclusive() -> None:
    from vre import storage
    from vre.storage import claim_next_task, recover_expired_task_leases

    engagement, attempt = _queued_worker_poc_attempt()
    claimed = claim_next_task(
        worker_id="poc-lease-worker", actor="poc-lease-worker",
        engagement_id=engagement.engagement_id,
    )
    assert claimed is not None and claimed.task_id == attempt.task_id
    expired_at = (datetime.now(UTC) - timedelta(minutes=1)).isoformat()
    with storage._connect() as connection:
        connection.execute(
            "UPDATE tasks SET lease_expires_at = ? WHERE task_id = ?",
            (expired_at, attempt.task_id),
        )

    recovered = recover_expired_task_leases(actor="poc-lease-recovery")

    assert attempt.task_id in recovered
    recovered_task = get_task(attempt.task_id)
    assert recovered_task is not None and recovered_task.status is TaskStatus.FAILED
    recovered_attempt = get_poc_execution_attempt(attempt.attempt_id)
    assert recovered_attempt is not None
    assert recovered_attempt.status == "inconclusive"


def test_blocked_worker_dispatch_finalizes_queued_poc_attempt(monkeypatch) -> None:
    from vre import storage
    from vre.storage import claim_next_task

    engagement, attempt = _queued_worker_poc_attempt()
    monkeypatch.setattr(
        storage, "get_engagement",
        lambda _engagement_id: SimpleNamespace(status="completed"),
    )
    claimed = claim_next_task(
        worker_id="poc-block-worker", actor="poc-block-worker",
        engagement_id=engagement.engagement_id,
    )

    assert claimed is None
    blocked_task = get_task(attempt.task_id)
    assert blocked_task is not None and blocked_task.status is TaskStatus.BLOCKED
    blocked_attempt = get_poc_execution_attempt(attempt.attempt_id)
    assert blocked_attempt is not None and blocked_attempt.status == "failed"


def test_worker_executes_explicitly_queued_poc_and_finalizes_task(monkeypatch) -> None:
    from vre.core.models import Finding, ResearchReport
    from vre.storage import get_engagement_findings, save_report

    project = create_project("Worker PoC execution")
    engagement = create_engagement(
        project.project_id, "Worker PoC execution", operating_mode="manual",
        scope_mode="unscoped", execution_impact_profile="intrusive",
    )
    save_report(ResearchReport(
        engagement_id=engagement.engagement_id, parser="nuclei_jsonl",
        services=[], findings=[Finding(
            source="nuclei", title="Worker PoC finding",
            host="worker-poc-target.example.test",
            matched_at="https://worker-poc-target.example.test/check",
        )], vulnerabilities=[],
    ))
    finding = get_engagement_findings(engagement.engagement_id)[0]
    poc = create_poc(
        title="Queued diagnostic", purpose="Exercise the Worker PoC lifecycle.",
        origin="user_authored", poc_type="diagnostic", language="python",
        source_code="print('worker-poc')", author="worker-test",
        engagement_id=engagement.engagement_id, finding_id=finding.finding_id,
    )
    attempt = start_poc_execution_attempt(
        poc.poc_id, actor="worker-test", idempotency_key="worker-poc-queued-001",
        risk_acknowledged=True, acknowledgement_reason="Explicit queued test run.",
        execution_mode="worker_queued", timeout_seconds=15,
    )
    assert attempt.task_id is not None
    assert get_task(attempt.task_id).status is TaskStatus.QUEUED

    async def fake_execute(**kwargs):
        assert kwargs["source_code"] == "print('worker-poc')"
        assert kwargs["timeout_seconds"] == 15
        await kwargs["on_output"]("stdout", "worker-poc\n")
        await kwargs["on_output"]("stdout", "Authorization: Bearer worker-")
        await kwargs["on_output"]("stdout", "secret-token\n")
        await kwargs["on_output"]("stderr", "worker-warning\n")
        return {
            "performed": True, "runtime_argv": ["python"], "arguments": [],
            "exit_code": 0, "error": None, "timed_out": False,
            "stdout": "worker-poc\\n", "stderr": "",
        }

    monkeypatch.setattr("vre.worker.execute_poc_source_async", fake_execute)
    worker = TaskWorker(WorkerConfig(worker_id="worker-poc-queue-test"))
    assert asyncio.run(worker.run_once(engagement_id=engagement.engagement_id)) is True
    completed_task = get_task(attempt.task_id)
    completed_attempt = get_poc_execution_attempt(attempt.attempt_id)
    assert completed_task is not None and completed_task.status is TaskStatus.SUCCEEDED
    assert completed_task.result["outcome"] == "succeeded"
    assert completed_attempt is not None and completed_attempt.status == "succeeded"
    assert len(completed_attempt.evidence_record_ids) == 1
    from vre.storage import list_task_events
    output_events = [
        event for event in list_task_events(attempt.task_id)
        if event.event_type == "poc_output"
    ]
    assert [(event.payload["stream"], event.payload["chunk"]) for event in output_events] == [
        ("stdout", "worker-poc\n"),
        ("stdout", "Authorization: Bearer [REDACTED]\n"),
        ("stderr", "worker-warning\n"),
    ]
    assert all("worker-secret-token" not in event.payload["chunk"] for event in output_events)
    assert list_task_events(
        attempt.task_id, after_event_id=output_events[0].event_id
    )[0].event_id == output_events[1].event_id



def test_queued_worker_poc_can_be_cancelled_before_dispatch() -> None:
    from vre.poc_engine import get_poc_execution_attempt
    from vre.storage import transition_task_record

    engagement, attempt = _queued_worker_poc_attempt()
    assert attempt.task_id is not None
    queued = get_task(attempt.task_id)
    assert queued is not None and queued.status is TaskStatus.QUEUED

    transition_task_record(
        attempt.task_id,
        TaskAction.CANCEL,
        actor="operator-cancel-before-start",
    )

    cancelled_task = get_task(attempt.task_id)
    cancelled_attempt = get_poc_execution_attempt(attempt.attempt_id)
    assert cancelled_task is not None and cancelled_task.status is TaskStatus.CANCELLED
    assert cancelled_attempt is not None and cancelled_attempt.status == "cancelled"
    assert cancelled_attempt.result == {
        "summary": "Operator cancelled the queued PoC before Worker execution."
    }


def test_worker_cancellation_terminates_queued_poc_descendants(tmp_path) -> None:
    import time

    from vre.poc_engine import get_poc_execution_attempt
    from vre.storage import transition_task_record

    child_pid_file = tmp_path / "child.pid"
    child_marker = tmp_path / "child-survived.txt"
    child_code = (
        "import pathlib,time; time.sleep(2); "
        f"pathlib.Path({str(child_marker)!r}).write_text('survived')"
    )
    source_code = (
        "import pathlib,subprocess,sys,time;"
        f"child=subprocess.Popen([sys.executable,'-c',{child_code!r}]);"
        f"pathlib.Path({str(child_pid_file)!r}).write_text(str(child.pid));"
        "time.sleep(30)"
    )
    engagement, attempt = _queued_worker_poc_attempt(source_code=source_code)
    assert attempt.task_id is not None
    worker = TaskWorker(
        WorkerConfig(worker_id="worker-poc-descendant-cancel", lease_seconds=12)
    )

    async def scenario() -> None:
        running = asyncio.create_task(
            worker.run_once(engagement_id=engagement.engagement_id)
        )
        deadline = asyncio.get_running_loop().time() + 10
        while not child_pid_file.exists():
            if running.done():
                await running
                raise AssertionError("PoC Worker exited before launching its child.")
            if asyncio.get_running_loop().time() >= deadline:
                running.cancel()
                await asyncio.gather(running, return_exceptions=True)
                raise TimeoutError("PoC Worker did not publish the child PID.")
            await asyncio.sleep(0.05)
        await asyncio.to_thread(
            transition_task_record,
            attempt.task_id,
            TaskAction.CANCEL,
            actor="operator-cancel-test",
        )
        await asyncio.wait_for(running, timeout=10)

    asyncio.run(scenario())
    time.sleep(2.5)

    cancelled_task = get_task(attempt.task_id)
    cancelled_attempt = get_poc_execution_attempt(attempt.attempt_id)
    assert cancelled_task is not None and cancelled_task.status is TaskStatus.CANCELLED
    assert cancelled_attempt is not None and cancelled_attempt.status == "cancelled"
    assert not child_marker.exists(), (
        "PoC descendant process survived the persisted Task cancellation."
    )
