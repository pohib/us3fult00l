import json
from datetime import UTC, datetime

from vre.input.kubernetes import (
    correlate_kubernetes_audit_events,
    diff_kubernetes_workload_templates,
    parse_kubernetes_audit_events_json,
    parse_kubernetes_inventory_json,
)
from vre.input.kubernetes_audit_chain import correlate_kubernetes_controller_audit_chains


def uid(n):
    return f"00000000-0000-0000-0000-{n:012d}"


def event(object_uid, name, resource, group, stamp, audit_id, verb="create", code=201):
    return {
        "kind": "Event", "apiVersion": "audit.k8s.io/v1", "auditID": audit_id,
        "stage": "ResponseComplete", "stageTimestamp": stamp, "verb": verb,
        "user": {"username": "system:serviceaccount:kube-system:replicaset-controller"},
        "objectRef": {"apiGroup": group, "resource": resource, "namespace": "apps",
                      "name": name, "uid": object_uid},
        "responseStatus": {"code": code},
    }


def inventory(children, image):
    objects = [{
        "kind": "Deployment",
        "metadata": {"uid": uid(1), "name": "web", "namespace": "apps"},
        "spec": {"template": {"spec": {"containers": [{"name": "web", "image": image}]}}},
    }]
    if children:
        objects.extend([
            {
                "kind": "ReplicaSet",
                "metadata": {"uid": uid(2), "name": "web-rs", "namespace": "apps",
                             "ownerReferences": [{"kind": "Deployment", "name": "web",
                                                  "uid": uid(1), "controller": True}]},
                "spec": {"template": {"spec": {"containers": [{"name": "web", "image": image}]}}},
            },
            {
                "kind": "Pod",
                "metadata": {"uid": uid(3), "name": "web-pod", "namespace": "apps",
                             "ownerReferences": [{"kind": "ReplicaSet", "name": "web-rs",
                                                  "uid": uid(2), "controller": True}]},
                "spec": {"containers": [{"name": "web", "image": image}]},
            },
        ])
    return parse_kubernetes_inventory_json(json.dumps(objects), cluster_id="cluster-a")


def correlate(before, after, events_raw):
    changes = diff_kubernetes_workload_templates(before, after)
    events = parse_kubernetes_audit_events_json(json.dumps(events_raw))
    start = datetime(2026, 12, 6, 5, 0, tzinfo=UTC)
    end = datetime(2026, 12, 6, 6, 0, tzinfo=UTC)
    parents = correlate_kubernetes_audit_events(
        changes, events, cluster_id="cluster-a",
        previous_captured_at=start, current_captured_at=end,
    )
    result = correlate_kubernetes_controller_audit_chains(
        changes, parents, before, after, events, cluster_id="cluster-a",
        previous_captured_at=start, current_captured_at=end,
    )
    return result


def test_deployment_replicaset_pod_exact_uid_audit_sequence():
    before, after = inventory(False, "web:v1"), inventory(True, "web:v2")
    raw = [
        event(uid(1), "web", "deployments", "apps", "2026-12-06T05:30:00Z", "a1", "patch"),
        event(uid(2), "web-rs", "replicasets", "apps", "2026-12-06T05:30:01Z", "a2"),
        event(uid(3), "web-pod", "pods", "", "2026-12-06T05:30:02Z", "a3"),
    ]
    chains = correlate(before, after, raw)
    assert len(chains) == 1
    assert [part.split("[")[0] for part in chains[0].object_chain] == [
        "Deployment/web", "ReplicaSet/web-rs", "Pod/web-pod"
    ]
    assert chains[0].audit_event_ids == ("a1", "a2", "a3")
    assert chains[0].sequence_assessment == "exact_uid_audit_sequence_temporally_compatible"
    assert not chains[0].controller_identity_verified
    assert not chains[0].causal_link_established


def test_missing_intermediate_event_remains_an_evidence_gap():
    before, after = inventory(False, "web:v1"), inventory(True, "web:v2")
    raw = [
        event(uid(1), "web", "deployments", "apps", "2026-12-06T05:30:00Z", "a1", "patch"),
        event(uid(3), "web-pod", "pods", "", "2026-12-06T05:30:02Z", "a3"),
    ]
    chains = correlate(before, after, raw)
    assert chains[0].sequence_assessment == "incomplete_audit_sequence"
    assert chains[0].missing_audit_objects == ("ReplicaSet/web-rs",)


def test_denied_uid_mismatched_pod_event_is_not_correlated():
    before, after = inventory(False, "web:v1"), inventory(True, "web:v2")
    raw = [
        event(uid(1), "web", "deployments", "apps", "2026-12-06T05:30:00Z", "a1", "patch"),
        event(uid(2), "web-rs", "replicasets", "apps", "2026-12-06T05:30:01Z", "a2"),
        event(uid(99), "web-pod", "pods", "", "2026-12-06T05:30:02Z", "a3", code=403),
    ]
    chains = correlate(before, after, raw)
    assert chains[0].sequence_assessment == "incomplete_audit_sequence"
    assert "Pod/web-pod" in chains[0].missing_audit_objects


def test_audit_sequence_order_is_checked_in_owner_chain_order():
    before, after = inventory(False, "web:v1"), inventory(True, "web:v2")
    raw = [
        event(uid(1), "web", "deployments", "apps",
              "2026-12-06T05:30:02Z", "a1", "patch"),
        event(uid(2), "web-rs", "replicasets", "apps",
              "2026-12-06T05:30:01Z", "a2"),
        event(uid(3), "web-pod", "pods", "",
              "2026-12-06T05:30:03Z", "a3"),
    ]
    chains = correlate(before, after, raw)
    assert chains[0].sequence_assessment == "audit_sequence_not_monotonic"
    assert chains[0].audit_event_ids == ("a1", "a2", "a3")



def test_retained_pod_uid_is_not_reported_as_new_controller_runtime_chain():
    before, after = inventory(True, "web:v1"), inventory(True, "web:v2")
    raw = [
        event(uid(1), "web", "deployments", "apps",
              "2026-12-06T05:30:00Z", "a1", "patch"),
        event(uid(2), "web-rs", "replicasets", "apps",
              "2026-12-06T05:30:01Z", "a2"),
        event(uid(3), "web-pod", "pods", "",
              "2026-12-06T05:30:02Z", "a3"),
    ]
    assert correlate(before, after, raw) == ()



def standalone_job_inventory(children, image):
    objects = [{
        "kind": "Job",
        "metadata": {"uid": uid(30), "name": "batch-run", "namespace": "apps"},
        "spec": {"template": {"spec": {
            "containers": [{"name": "worker", "image": image}]
        }}},
    }]
    if children:
        objects.append({
            "kind": "Pod",
            "metadata": {"uid": uid(31), "name": "batch-run-pod", "namespace": "apps",
                         "ownerReferences": [{"kind": "Job", "name": "batch-run",
                                              "uid": uid(30), "controller": True}]},
            "spec": {"containers": [{"name": "worker", "image": image}]},
        })
    return parse_kubernetes_inventory_json(json.dumps(objects), cluster_id="cluster-a")


def test_standalone_job_direct_pod_chain():
    before = standalone_job_inventory(False, "worker:v1")
    after = standalone_job_inventory(True, "worker:v2")
    raw = [
        event(uid(30), "batch-run", "jobs", "batch",
              "2026-12-06T05:30:00Z", "j1", "patch"),
        event(uid(31), "batch-run-pod", "pods", "",
              "2026-12-06T05:30:01Z", "j2"),
    ]
    chains = correlate(before, after, raw)
    assert len(chains) == 1
    assert [part.split("[")[0] for part in chains[0].object_chain] == [
        "Job/batch-run", "Pod/batch-run-pod"
    ]
    assert chains[0].sequence_assessment == "exact_uid_audit_sequence_temporally_compatible"

def daemonset_inventory(pods, image, *, ambiguous=False):
    objects = [{
        "kind": "DaemonSet",
        "metadata": {"uid": uid(40), "name": "node-agent", "namespace": "apps"},
        "spec": {"template": {"spec": {
            "containers": [{"name": "agent", "image": image}]
        }}},
    }]
    for index in range(pods):
        owner_references = [{
            "kind": "DaemonSet", "name": "node-agent",
            "uid": uid(40), "controller": True,
        }]
        if ambiguous:
            owner_references.append({
                "kind": "ReplicaSet", "name": "other-controller",
                "uid": uid(41), "controller": True,
            })
        objects.append({
            "kind": "Pod",
            "metadata": {
                "uid": uid(50 + index),
                "name": f"node-agent-{index}",
                "namespace": "apps",
                "ownerReferences": owner_references,
            },
            "spec": {"containers": [{"name": "agent", "image": image}]},
        })
    return parse_kubernetes_inventory_json(json.dumps(objects), cluster_id="cluster-a")


def test_daemonset_direct_pod_chain_requires_exact_uid_audit_event():
    before = daemonset_inventory(0, "agent:v1")
    after = daemonset_inventory(1, "agent:v2")
    raw = [
        event(uid(40), "node-agent", "daemonsets", "apps",
              "2026-12-06T05:30:00Z", "d1", "patch"),
        event(uid(50), "node-agent-0", "pods", "",
              "2026-12-06T05:30:01Z", "d2"),
    ]
    chains = correlate(before, after, raw)
    assert len(chains) == 1
    assert [part.split("[")[0] for part in chains[0].object_chain] == [
        "DaemonSet/node-agent", "Pod/node-agent-0"
    ]
    assert chains[0].audit_event_ids == ("d1", "d2")
    assert chains[0].sequence_assessment == "exact_uid_audit_sequence_temporally_compatible"
    assert not chains[0].controller_identity_verified
    assert not chains[0].causal_link_established


def test_multiple_new_pods_of_one_controller_produce_independent_chains():
    before = daemonset_inventory(0, "agent:v1")
    after = daemonset_inventory(3, "agent:v2")
    raw = [
        event(uid(40), "node-agent", "daemonsets", "apps",
              "2026-12-06T05:30:00Z", "m0", "patch"),
        *[
            event(uid(50 + index), f"node-agent-{index}", "pods", "",
                  f"2026-12-06T05:30:0{index + 1}Z", f"m{index + 1}")
            for index in range(3)
        ],
    ]
    chains = correlate(before, after, raw)
    assert len(chains) == 3
    assert [chain.pod_uid for chain in chains] == [uid(50), uid(51), uid(52)]
    assert [chain.audit_event_ids for chain in chains] == [
        ("m0", "m1"), ("m0", "m2"), ("m0", "m3")
    ]
    assert all(
        chain.sequence_assessment == "exact_uid_audit_sequence_temporally_compatible"
        and not chain.causal_link_established
        for chain in chains
    )


def test_ambiguous_multiple_controller_owner_references_are_not_attributed():
    before = daemonset_inventory(0, "agent:v1")
    after = daemonset_inventory(1, "agent:v2", ambiguous=True)
    raw = [
        event(uid(40), "node-agent", "daemonsets", "apps",
              "2026-12-06T05:30:00Z", "a1", "patch"),
        event(uid(50), "node-agent-0", "pods", "",
              "2026-12-06T05:30:01Z", "a2"),
    ]
    assert correlate(before, after, raw) == ()


def test_non_controller_owner_reference_does_not_create_controller_chain():
    before = daemonset_inventory(0, "agent:v1")
    after = daemonset_inventory(1, "agent:v2")
    pod = next(item for item in after.objects if item.kind == "Pod")
    pod.owner_references[0]["controller"] = "false"
    raw = [
        event(uid(40), "node-agent", "daemonsets", "apps",
              "2026-12-06T05:30:00Z", "n1", "patch"),
        event(uid(50), "node-agent-0", "pods", "",
              "2026-12-06T05:30:01Z", "n2"),
    ]
    assert correlate(before, after, raw) == ()


def test_missing_or_cross_namespace_owner_reference_does_not_create_chain():
    before = daemonset_inventory(0, "agent:v1")
    after = daemonset_inventory(1, "agent:v2")
    pod = next(item for item in after.objects if item.kind == "Pod")
    pod.owner_references[0]["uid"] = uid(99)
    raw = [
        event(uid(40), "node-agent", "daemonsets", "apps",
              "2026-12-06T05:30:00Z", "x1", "patch"),
        event(uid(50), "node-agent-0", "pods", "",
              "2026-12-06T05:30:01Z", "x2"),
    ]
    assert correlate(before, after, raw) == ()

    after = daemonset_inventory(1, "agent:v2")
    pod = next(item for item in after.objects if item.kind == "Pod")
    pod.namespace = "other"
    assert correlate(before, after, raw) == ()



def test_daemonset_change_correlates_multiple_new_pods_without_flattening_ownership():
    daemonset_uid = uid(20)
    pod_one_uid = uid(21)
    pod_two_uid = uid(22)

    def snapshot(image, include_pods):
        objects = [{
            "kind": "DaemonSet",
            "metadata": {"uid": daemonset_uid, "name": "node-agent", "namespace": "apps"},
            "spec": {"template": {"spec": {
                "containers": [{"name": "agent", "image": image}],
            }}},
        }]
        if include_pods:
            for pod_uid, name in (
                (pod_one_uid, "node-agent-one"),
                (pod_two_uid, "node-agent-two"),
            ):
                objects.append({
                    "kind": "Pod",
                    "metadata": {
                        "uid": pod_uid, "name": name, "namespace": "apps",
                        "ownerReferences": [{
                            "uid": daemonset_uid, "kind": "DaemonSet",
                            "name": "node-agent", "controller": True,
                        }],
                    },
                    "spec": {"containers": [{"name": "agent", "image": image}]},
                })
        return parse_kubernetes_inventory_json(
            json.dumps(objects), cluster_id="cluster-a"
        )

    before = snapshot("agent:v1", False)
    after = snapshot("agent:v2", True)
    raw_events = [
        event(
            daemonset_uid, "node-agent", "daemonsets", "apps",
            "2026-12-06T05:30:00Z", "daemonset-change", "patch",
        ),
        event(
            pod_one_uid, "node-agent-one", "pods", "",
            "2026-12-06T05:30:01Z", "pod-one",
        ),
        event(
            pod_two_uid, "node-agent-two", "pods", "",
            "2026-12-06T05:30:02Z", "pod-two",
        ),
    ]

    chains = correlate(before, after, raw_events)

    assert len(chains) == 2
    assert {item.pod_uid for item in chains} == {pod_one_uid, pod_two_uid}
    assert all(item.workload_uid == daemonset_uid for item in chains)
    assert all(
        item.sequence_assessment == "exact_uid_audit_sequence_temporally_compatible"
        for item in chains
    )
    assert {item.audit_event_ids for item in chains} == {
        ("daemonset-change", "pod-one"),
        ("daemonset-change", "pod-two"),
    }
    assert all(not item.causal_link_established for item in chains)


def test_audit_chain_resolves_intermediate_owner_from_previous_snapshot():
    daemon_uid, replica_uid, pod_uid = uid(70), uid(71), uid(72)
    previous = parse_kubernetes_inventory_json(json.dumps([
        {
            "kind": "Deployment",
            "metadata": {"uid": daemon_uid, "name": "web", "namespace": "apps"},
            "spec": {"template": {"spec": {
                "containers": [{"name": "web", "image": "web:v1"}]
            }}},
        },
        {
            "kind": "ReplicaSet",
            "metadata": {
                "uid": replica_uid, "name": "web-rs", "namespace": "apps",
                "ownerReferences": [{
                    "uid": daemon_uid, "kind": "Deployment", "name": "web",
                    "controller": True,
                }],
            },
        },
    ]), cluster_id="cluster-a")
    current = parse_kubernetes_inventory_json(json.dumps([
        {
            "kind": "Deployment",
            "metadata": {"uid": daemon_uid, "name": "web", "namespace": "apps"},
            "spec": {"template": {"spec": {
                "containers": [{"name": "web", "image": "web:v2"}]
            }}},
        },
        {
            "kind": "Pod",
            "metadata": {
                "uid": pod_uid, "name": "web-pod", "namespace": "apps",
                "ownerReferences": [{
                    "uid": replica_uid, "kind": "ReplicaSet", "name": "web-rs",
                    "controller": True,
                }],
            },
            "spec": {"containers": [{"name": "web", "image": "web:v2"}]},
        },
    ]), cluster_id="cluster-a")
    raw = [
        event(daemon_uid, "web", "deployments", "apps",
              "2026-12-06T05:30:00Z", "gap-a", "patch"),
        event(replica_uid, "web-rs", "replicasets", "apps",
              "2026-12-06T05:30:01Z", "gap-b"),
        event(pod_uid, "web-pod", "pods", "",
              "2026-12-06T05:30:02Z", "gap-c"),
    ]
    changes = diff_kubernetes_workload_templates(previous, current)
    parsed = parse_kubernetes_audit_events_json(json.dumps(raw))
    start = datetime(2026, 12, 6, 5, 0, tzinfo=UTC)
    end = datetime(2026, 12, 6, 6, 0, tzinfo=UTC)
    parents = correlate_kubernetes_audit_events(
        changes, parsed, cluster_id="cluster-a",
        previous_captured_at=start, current_captured_at=end,
    )

    chains = correlate_kubernetes_controller_audit_chains(
        changes, parents, previous, current, parsed, cluster_id="cluster-a",
        previous_captured_at=start, current_captured_at=end,
    )

    assert len(chains) == 1
    assert chains[0].object_chain == (
        f"Deployment/web[{daemon_uid}]",
        f"ReplicaSet/web-rs[{replica_uid}]",
        f"Pod/web-pod[{pod_uid}]",
    )
    assert chains[0].audit_event_ids == ("gap-a", "gap-b", "gap-c")


def test_parent_audit_chain_uses_response_complete_stage_not_earlier_request_received():
    before, after = inventory(False, "web:v1"), inventory(True, "web:v2")
    parent_response = event(
        uid(1), "web", "deployments", "apps",
        "2026-12-06T05:30:00Z", "shared-parent-id", "patch",
    )
    parent_received = {
        **parent_response,
        "stage": "RequestReceived",
        "stageTimestamp": "2026-12-06T05:29:00Z",
    }
    raw = [
        parent_received,
        parent_response,
        event(uid(2), "web-rs", "replicasets", "apps",
              "2026-12-06T05:29:30Z", "child-rs"),
        event(uid(3), "web-pod", "pods", "",
              "2026-12-06T05:29:45Z", "child-pod"),
    ]

    chains = correlate(before, after, raw)

    assert len(chains) == 1
    assert chains[0].audit_event_ids == (
        "shared-parent-id", "child-rs", "child-pod"
    )
    assert chains[0].sequence_assessment == "audit_sequence_not_monotonic"


def test_controller_chain_requires_audit_ids_for_every_selected_event():
    before, after = inventory(False, "web:v1"), inventory(True, "web:v2")
    replica_event = event(
        uid(2), "web-rs", "replicasets", "apps",
        "2026-12-06T05:30:01Z", "replicaset-create",
    )
    replica_event.pop("auditID")
    raw = [
        event(uid(1), "web", "deployments", "apps",
              "2026-12-06T05:30:00Z", "deployment-patch", "patch"),
        replica_event,
        event(uid(3), "web-pod", "pods", "",
              "2026-12-06T05:30:02Z", "pod-create"),
    ]

    chains = correlate(before, after, raw)

    assert len(chains) == 1
    assert chains[0].sequence_assessment == "incomplete_audit_sequence"
    assert chains[0].missing_audit_objects == ("ReplicaSet/web-rs",)
    assert chains[0].audit_event_ids == ("deployment-patch", "pod-create")


def test_cronjob_job_pod_chain_prefers_highest_changed_controller():
    cronjob_uid, job_uid, pod_uid = uid(80), uid(81), uid(82)

    def cronjob_snapshot(image, include_runtime):
        objects = [{
            "kind": "CronJob",
            "metadata": {
                "uid": cronjob_uid, "name": "nightly", "namespace": "apps",
            },
            "spec": {"jobTemplate": {"spec": {"template": {"spec": {
                "containers": [{"name": "worker", "image": image}],
            }}}}},
        }]
        if include_runtime:
            objects.extend([
                {
                    "kind": "Job",
                    "metadata": {
                        "uid": job_uid, "name": "nightly-run", "namespace": "apps",
                        "ownerReferences": [{
                            "uid": cronjob_uid, "kind": "CronJob", "name": "nightly",
                            "controller": True,
                        }],
                    },
                    "spec": {"template": {"spec": {
                        "containers": [{"name": "worker", "image": image}],
                    }}},
                },
                {
                    "kind": "Pod",
                    "metadata": {
                        "uid": pod_uid, "name": "nightly-run-pod", "namespace": "apps",
                        "ownerReferences": [{
                            "uid": job_uid, "kind": "Job", "name": "nightly-run",
                            "controller": True,
                        }],
                    },
                    "spec": {"containers": [{"name": "worker", "image": image}]},
                },
            ])
        return parse_kubernetes_inventory_json(
            json.dumps(objects), cluster_id="cluster-a"
        )

    before = cronjob_snapshot("worker:v1", False)
    after = cronjob_snapshot("worker:v2", True)
    raw = [
        event(cronjob_uid, "nightly", "cronjobs", "batch",
              "2026-12-06T05:30:00Z", "cronjob-update", "patch", 200),
        event(job_uid, "nightly-run", "jobs", "batch",
              "2026-12-06T05:30:01Z", "job-create"),
        event(pod_uid, "nightly-run-pod", "pods", "",
              "2026-12-06T05:30:02Z", "cron-pod-create"),
    ]

    chains = correlate(before, after, raw)

    assert len(chains) == 1
    assert chains[0].workload_kind == "CronJob"
    assert chains[0].object_chain == (
        f"CronJob/nightly[{cronjob_uid}]",
        f"Job/nightly-run[{job_uid}]",
        f"Pod/nightly-run-pod[{pod_uid}]",
    )
    assert chains[0].audit_event_ids == (
        "cronjob-update", "job-create", "cron-pod-create"
    )
    assert chains[0].sequence_assessment == (
        "exact_uid_audit_sequence_temporally_compatible"
    )
