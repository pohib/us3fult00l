"""Regression tests for stage-aware Task projections."""

from types import SimpleNamespace

from vre.application.stage_hub import project_stage_activity, task_matches_stage


def test_task_stage_attribution_takes_precedence_over_legacy_tool_mapping() -> None:
    task = SimpleNamespace(
        tool_id="nmap",
        input={"aptt_stage": {"stage_id": "vulnerability_research"}},
    )
    assert task_matches_stage(
        task, stage_id="vulnerability_research", operation_ids={"web.vulnerability_scan"}
    )
    assert not task_matches_stage(
        task, stage_id="external_reconnaissance", operation_ids={"network.service_inventory"}
    )


def test_legacy_core_operation_tasks_are_projected_by_operation_id() -> None:
    task = SimpleNamespace(
        tool_id="nmap",
        input={"aptt_core_operation": {"operation_id": "network.service_inventory"}},
    )
    assert task_matches_stage(
        task, stage_id="external_reconnaissance", operation_ids={"network.service_inventory"}
    )
    assert not task_matches_stage(
        task, stage_id="vulnerability_research", operation_ids={"web.vulnerability_scan"}
    )


def test_legacy_worker_tasks_are_projected_by_tool_stage_mapping() -> None:
    nmap = SimpleNamespace(tool_id="nmap", input={})
    nuclei = SimpleNamespace(tool_id="nuclei", input={})
    poc = SimpleNamespace(tool_id="poc_operator", input={})
    assert task_matches_stage(nmap, stage_id="external_reconnaissance")
    assert task_matches_stage(nuclei, stage_id="vulnerability_research")
    assert task_matches_stage(poc, stage_id="poc_engineering")
    assert not task_matches_stage(nmap, stage_id="vulnerability_research")


def test_engagement_setup_keeps_assessment_wide_task_projection() -> None:
    task = SimpleNamespace(tool_id="custom_tool", input={})
    assert task_matches_stage(task, stage_id="engagement_setup")


def test_stage_activity_projection_filters_empty_stage_instead_of_leaking_engagement_data():
    unrelated_plan = {"operation_id": "network.service_inventory"}
    stage_task = SimpleNamespace(
        task_id="stage-task",
        tool_id="poc_operator",
        input={"aptt_stage": {"stage_id": "initial_access"}},
        result={"report_id": 41},
    )
    unrelated_task = SimpleNamespace(
        task_id="other-task",
        tool_id="nmap",
        input={"aptt_stage": {"stage_id": "external_reconnaissance"}},
        result={"report_id": 42},
    )
    stage_finding = SimpleNamespace(last_report_id=41)
    unrelated_finding = SimpleNamespace(last_report_id=42)

    projection = project_stage_activity(
        stage_id="initial_access",
        operations=[],
        plans=[unrelated_plan],
        tasks=[stage_task, unrelated_task],
        findings=[stage_finding, unrelated_finding],
    )

    assert projection.plans == ()
    assert projection.tasks == (stage_task,)
    assert projection.findings == (stage_finding,)


def test_stage_activity_projection_uses_operation_and_report_lineage():
    operation = {"operation_id": "network.service_inventory"}
    matching_plan = {"operation_id": "network.service_inventory"}
    unrelated_plan = {"operation_id": "web.vulnerability_scan"}
    matching_task = SimpleNamespace(
        tool_id="nmap",
        input={"aptt_core_operation": {"operation_id": "network.service_inventory"}},
        result={"report_id": 51},
    )
    unrelated_task = SimpleNamespace(
        tool_id="nuclei",
        input={"aptt_core_operation": {"operation_id": "web.vulnerability_scan"}},
        result={"report_id": 52},
    )
    matching_finding = SimpleNamespace(last_report_id=51)
    unrelated_finding = SimpleNamespace(last_report_id=52)

    projection = project_stage_activity(
        stage_id="external_reconnaissance",
        operations=[operation],
        plans=[matching_plan, unrelated_plan],
        tasks=[matching_task, unrelated_task],
        findings=[matching_finding, unrelated_finding],
    )

    assert projection.plans == (matching_plan,)
    assert projection.tasks == (matching_task,)
    assert projection.findings == (matching_finding,)


def test_assessment_wide_stage_activity_keeps_all_engagement_records():
    plan = {"operation_id": "network.service_inventory"}
    task = SimpleNamespace(
        tool_id="nmap",
        input={"aptt_stage": {"stage_id": "external_reconnaissance"}},
        result={"report_id": 61},
    )
    finding = SimpleNamespace(last_report_id=61)

    for stage_id in ("engagement_setup", "reporting"):
        projection = project_stage_activity(
            stage_id=stage_id,
            operations=[],
            plans=[plan],
            tasks=[task],
            findings=[finding],
        )
        assert projection.plans == (plan,)
        assert projection.tasks == (task,)
        assert projection.findings == (finding,)



def test_poc_operator_task_projects_its_direct_finding_link_without_report_id() -> None:
    poc_task = SimpleNamespace(
        task_id="poc-task",
        tool_id="poc_operator",
        input={"finding_ids": ["finding-poc"]},
        result={},
    )
    linked_finding = SimpleNamespace(finding_id="finding-poc", last_report_id=None)
    unrelated_finding = SimpleNamespace(finding_id="finding-other", last_report_id=None)

    projection = project_stage_activity(
        stage_id="poc_engineering",
        operations=[{"operation_id": "poc.engineering_review"}],
        plans=[],
        tasks=[poc_task],
        findings=[linked_finding, unrelated_finding],
    )

    assert projection.tasks == (poc_task,)
    assert projection.findings == (linked_finding,)


def test_stage_projection_accepts_singular_legacy_finding_id() -> None:
    task = SimpleNamespace(
        task_id="legacy-poc-task",
        tool_id="poc_operator",
        input={"finding_id": "finding-legacy"},
        result={},
    )
    finding = SimpleNamespace(finding_id="finding-legacy", last_report_id=None)

    projection = project_stage_activity(
        stage_id="poc_engineering",
        operations=[],
        plans=[],
        tasks=[task],
        findings=[finding],
    )

    assert projection.findings == (finding,)


def test_stage_projection_includes_only_pocs_linked_to_stage_findings_or_tasks():
    stage_task = SimpleNamespace(
        task_id="poc-task",
        tool_id="poc_operator",
        input={
            "aptt_stage": {"stage_id": "external_reconnaissance"},
            "poc_id": "poc-task-linked",
            "finding_ids": ["finding-recon"],
        },
        result={},
    )
    stage_finding = SimpleNamespace(finding_id="finding-recon", last_report_id=None)
    finding_poc = SimpleNamespace(poc_id="poc-finding-linked", finding_id="finding-recon")
    task_poc = SimpleNamespace(poc_id="poc-task-linked", finding_id=None)
    unrelated_poc = SimpleNamespace(poc_id="poc-other", finding_id="finding-other")
    standalone_poc = SimpleNamespace(poc_id="poc-standalone", finding_id=None)

    projection = project_stage_activity(
        stage_id="external_reconnaissance",
        operations=[],
        plans=[],
        tasks=[stage_task],
        findings=[stage_finding],
        pocs=[finding_poc, task_poc, unrelated_poc, standalone_poc],
    )

    assert [item.poc_id for item in projection.pocs] == [
        "poc-finding-linked", "poc-task-linked"
    ]


def test_poc_engineering_stage_shows_all_campaign_pocs():
    first = SimpleNamespace(poc_id="poc-one", finding_id="finding-one")
    second = SimpleNamespace(poc_id="poc-two", finding_id=None)

    projection = project_stage_activity(
        stage_id="poc_engineering",
        operations=[],
        plans=[],
        tasks=[],
        findings=[],
        pocs=[first, second],
    )

    assert [item.poc_id for item in projection.pocs] == ["poc-one", "poc-two"]


def test_finding_linked_poc_task_is_projected_into_finding_stage():
    finding_task = SimpleNamespace(
        task_id="task-recon",
        tool_id="nmap",
        input={"finding_ids": ["finding-recon"]},
        result=None,
    )
    poc_task = SimpleNamespace(
        task_id="task-poc",
        tool_id="poc_operator",
        input={"finding_ids": ["finding-recon"], "poc_id": "poc-recon"},
        result=None,
    )
    finding = SimpleNamespace(finding_id="finding-recon", last_report_id=None)

    projection = project_stage_activity(
        stage_id="external_reconnaissance",
        operations=[],
        plans=[],
        tasks=[finding_task, poc_task],
        findings=[finding],
    )

    assert [item.task_id for item in projection.tasks] == [
        "task-recon", "task-poc"
    ]
