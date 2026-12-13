from __future__ import annotations

import json

from vre.core.findings import stable_finding_id
from vre.core.models import Finding, ResearchReport
from vre.storage import (
    _connect,
    add_asset_observation,
    create_engagement,
    create_project,
    get_engagement_attack_graph_projection,
    save_report,
)


def _links_for(engagement_id: str, finding_id: str) -> list[dict[str, object]]:
    with _connect() as connection:
        rows = connection.execute(
            """
            SELECT asset_id, relationship_type, source, confidence, evidence_json
            FROM finding_asset_links
            WHERE engagement_id = ? AND finding_id = ?
            """,
            (engagement_id, finding_id),
        ).fetchall()
    return [
        {
            "asset_id": row["asset_id"],
            "relationship_type": row["relationship_type"],
            "source": row["source"],
            "confidence": row["confidence"],
            "evidence": (
                json.loads(row["evidence_json"])
                if isinstance(row["evidence_json"], str)
                else row["evidence_json"]
            ),
        }
        for row in rows
    ]


def test_finding_links_only_to_exact_matching_network_service() -> None:
    project = create_project("Finding service correlation")
    engagement = create_engagement(project.project_id, "External assessment")
    exact, _ = add_asset_observation(
        engagement.engagement_id,
        "network_service",
        "tcp://192.0.2.10:8443",
        source="nmap",
        source_ref="nmap:scan-1",
    )
    add_asset_observation(
        engagement.engagement_id,
        "network_service",
        "tcp://192.0.2.10:443",
        source="nmap",
        source_ref="nmap:scan-1",
    )
    finding = Finding(
        source="nuclei_json",
        template_id="exposed-admin",
        title="Exposed admin panel",
        host="192.0.2.10",
        matched_at="https://192.0.2.10:8443/admin",
    )
    save_report(
        ResearchReport(
            engagement_id=engagement.engagement_id,
            parser="nuclei_jsonl",
            services=[],
            findings=[finding],
        )
    )

    links = _links_for(
        engagement.engagement_id, stable_finding_id(finding)
    )

    assert len(links) == 1
    assert links[0]["asset_id"] == exact.asset_id
    assert links[0]["relationship_type"] == "observed_on_service"
    assert links[0]["source"] == "nuclei_json"
    assert links[0]["confidence"] == "unverified"
    assert links[0]["evidence"]["match_method"] == "exact_ip_port_protocol"
    assert links[0]["evidence"]["inference"] is False

    graph = get_engagement_attack_graph_projection(engagement.engagement_id)
    assert graph.counts["finding_service_links"] == 1
    assert len(graph.finding_links) == 1
    assert graph.finding_links[0].finding_id == stable_finding_id(finding)
    assert graph.finding_links[0].asset_id == exact.asset_id
    assert graph.finding_links[0].finding_title == "Exposed admin panel"
    assert graph.finding_links[0].confidence == "unverified"
    # Finding context is not promoted into a relationship/attack-path edge.
    assert len(graph.edges) == 0


def test_nuclei_hostname_finding_links_to_exact_resolved_ip_service() -> None:
    project = create_project("Nuclei resolved IP service correlation")
    engagement = create_engagement(project.project_id, "External assessment")
    exact, _ = add_asset_observation(
        engagement.engagement_id,
        "network_service",
        "tcp://192.0.2.30:8443",
        source="nmap",
        source_ref="nmap:resolved-ip",
    )
    add_asset_observation(
        engagement.engagement_id,
        "network_service",
        "tcp://192.0.2.30:443",
        source="nmap",
        source_ref="nmap:resolved-ip",
    )
    finding = Finding(
        source="nuclei_json",
        template_id="exposed-admin",
        title="Exposed admin panel",
        host="app.example.com",
        port=8443,
        matched_at="https://app.example.com:8443/admin",
        raw={"ip": "192.0.2.30"},
    )
    save_report(
        ResearchReport(
            engagement_id=engagement.engagement_id,
            parser="nuclei_jsonl",
            services=[],
            findings=[finding],
        )
    )

    links = _links_for(engagement.engagement_id, stable_finding_id(finding))

    assert len(links) == 1
    assert links[0]["asset_id"] == exact.asset_id
    assert links[0]["relationship_type"] == "observed_on_service"
    assert links[0]["confidence"] == "unverified"
    assert links[0]["evidence"]["host"] == "192.0.2.30"
    assert links[0]["evidence"]["port"] == 8443
    assert links[0]["evidence"]["match_method"] == "exact_ip_port_protocol"
    assert links[0]["evidence"]["inference"] is False


def test_finding_service_link_is_created_when_service_asset_arrives_later() -> None:
    project = create_project("Late service correlation")
    engagement = create_engagement(project.project_id, "External assessment")
    finding = Finding(
        source="nmap_xml",
        finding_id="udp-dns-observation",
        title="DNS service observation",
        host="192.0.2.20",
        port=53,
        raw={"protocol": "udp"},
    )
    save_report(
        ResearchReport(
            engagement_id=engagement.engagement_id,
            parser="nmap_xml",
            services=[],
            findings=[finding],
        )
    )
    service, _ = add_asset_observation(
        engagement.engagement_id,
        "network_service",
        "udp://192.0.2.20:53",
        source="nmap",
        source_ref="nmap:scan-2",
    )

    links = _links_for(
        engagement.engagement_id, stable_finding_id(finding)
    )

    assert len(links) == 1
    assert links[0]["asset_id"] == service.asset_id
    assert links[0]["evidence"]["protocol"] == "udp"
    assert links[0]["confidence"] == "unverified"
