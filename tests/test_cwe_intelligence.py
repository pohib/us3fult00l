from __future__ import annotations

from vre.core.models import Finding
from vre.cwe_intelligence import infer_cwe_hypotheses


def _infer(title: str, description: str = "", source: str = "scanner_json"):
    return infer_cwe_hypotheses(
        [
            Finding(
                source=source,
                finding_id="finding-000000000001",
                title=title,
                description=description,
                host="192.0.2.10",
            )
        ]
    )


def test_kubernetes_overprivileged_rbac_produces_low_confidence_cwe_269() -> None:
    hypotheses = _infer(
        "Kubernetes ClusterRoleBinding grants cluster-admin",
        "The binding attaches a broad role to a workload service account.",
        source="kubernetes_json",
    )

    assert [item.cwe_id for item in hypotheses] == ["CWE-269"]
    hypothesis = hypotheses[0]
    assert hypothesis.confidence == "low"
    assert "effective principal" in " ".join(hypothesis.missing_evidence)
    assert "source=kubernetes_json" in hypothesis.evidence_provenance[0]
    assert "finding-000000000001" in hypothesis.evidence_provenance[0]


def test_cloud_public_write_permission_produces_low_confidence_cwe_732() -> None:
    hypotheses = _infer(
        "Cloud storage bucket has anonymous write access",
        "Public write access to the bucket is enabled by its effective policy.",
        source="cloud_inventory",
    )

    assert [item.cwe_id for item in hypotheses] == ["CWE-732"]
    assert hypotheses[0].confidence == "low"
    assert "effective anonymous/public permissions" in " ".join(
        hypotheses[0].missing_evidence
    )


def test_generic_kubernetes_or_public_bucket_wording_does_not_infer_cwe() -> None:
    hypotheses = _infer(
        "Kubernetes ClusterRole exists",
        "The cloud bucket is public.",
        source="inventory",
    )

    assert hypotheses == []
