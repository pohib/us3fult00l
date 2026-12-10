from vre.core.planner import build_engagement_follow_up_plan


def _build_plan(*, count=1, hypotheses=None):
    return build_engagement_follow_up_plan(
        engagement={"engagement_id": "engagement-1", "assessment_profile": "hybrid"},
        gaps=[], recommendations=[],
        cwe_correlations=[{
            "cwe_id": "CWE-89", "asset_key": "api.example.test:443/v1/items",
            "finding_ids": ["finding-000000000000000000000001"],
            "sources": ["nuclei"] if count == 1 else ["burp", "nuclei"],
            "independent_source_count": count,
        }],
        cwe_hypotheses=hypotheses or [],
    )


def test_single_source_signal_requests_independent_evidence():
    action = _build_plan()["cwe_follow_up_actions"][0]
    assert action["corroboration_state"] == "single_source_follow_up"
    assert "independent source family" in action["next_action"]
    assert action["confirmation_status"] == "not_confirmed"
    assert action["automatic_validation"] is False


def test_independent_sources_request_focused_reproduction_not_confirmation():
    plan = _build_plan(count=2)
    action = plan["cwe_follow_up_actions"][0]
    assert action["corroboration_state"] == "independent_sources_correlated"
    assert action["independent_source_count"] == 2
    assert "Reproduce" in action["next_action"]
    assert plan["summary"]["cwe_correlation_count"] == 1
    assert action["confirmation_status"] == "not_confirmed"


def test_contradictory_evidence_is_reviewed_before_reproduction():
    action = _build_plan(count=2, hypotheses=[{
        "finding_id": "finding-000000000000000000000001", "cwe_id": "CWE-89",
        "hypothesis_id": "hypothesis-1", "status": "needs_evidence",
        "confidence": "medium", "contradictory_evidence_refs": ["counter-1"],
        "missing_evidence": ["authenticated reproduction"],
    }])["cwe_follow_up_actions"][0]
    assert action["corroboration_state"] == "contradictory_evidence_review"
    assert action["contradictory_evidence_refs"] == ["counter-1"]
    assert action["missing_evidence"][0] == "analyst disposition of contradictory evidence"
    assert "Review and disposition" in action["next_action"]


def test_malformed_correlation_without_asset_or_findings_is_ignored():
    plan = build_engagement_follow_up_plan(
        engagement={"engagement_id": "engagement-1"}, gaps=[], recommendations=[],
        cwe_correlations=[
            {"cwe_id": "CWE-89", "finding_ids": ["f1"], "sources": ["nuclei"]},
            {"asset_key": "host:443", "finding_ids": ["f2"], "sources": ["burp"]},
        ],
    )
    assert plan["cwe_follow_up_actions"] == []
