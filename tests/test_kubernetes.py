"""Tests for Kubernetes inventory parsing and evidence minimization."""

import json

import pytest

from vre.core.exceptions import ScanParseError
from vre.input.kubernetes import parse_kubernetes_inventory_json


def test_kubernetes_list_parser_preserves_uid_and_redacts_sensitive_labels() -> None:
    uid = "00000000-0000-0000-0000-000000000001"
    raw = json.dumps({"apiVersion": "v1", "kind": "List", "items": [{
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {
            "uid": uid, "name": "api", "namespace": "default",
            "labels": {"app": "api", "api-token": "sensitive"},
        },
        "spec": {
            "containers": [{
                "name": "api", "image": "api:latest",
                "env": [{"name": "PASSWORD", "value": "not-retained"}],
                "volumeMounts": [{"name": "secret", "mountPath": "/run/secrets"}],
            }],
        },
        "status": {"containerStatuses": [{
            "name": "api", "imageID": "docker-pullable://registry.example.test/api@sha256:"
            + "a" * 64, "ready": True,
        }]},
    }]})
    result = parse_kubernetes_inventory_json(raw, cluster_id="cluster-1")
    pod = result.objects[0]
    assert pod.uid == uid
    assert pod.labels["api-token"] == "[REDACTED]"
    assert pod.containers[0].image == "api:latest"
    assert pod.containers[0].image_id.endswith("a" * 64)
    serialized = result.model_dump_json()
    assert "not-retained" not in serialized
    assert "volumeMounts" not in serialized


def test_kubernetes_parser_rejects_duplicate_uids_and_bad_json() -> None:
    obj = {"apiVersion": "v1", "kind": "Namespace", "metadata": {
        "uid": "00000000-0000-0000-0000-000000000001", "name": "default"
    }}
    with pytest.raises(ScanParseError, match="duplicate object UID"):
        parse_kubernetes_inventory_json(json.dumps([obj, obj]), cluster_id="cluster-1")
    with pytest.raises(ScanParseError, match="Invalid Kubernetes inventory JSON"):
        parse_kubernetes_inventory_json("{", cluster_id="cluster-1")


def test_kubernetes_parser_accepts_typed_resource_list_envelopes() -> None:
    raw = json.dumps({
        "apiVersion": "v1",
        "kind": "NamespaceList",
        "items": [{
            "apiVersion": "v1", "kind": "Namespace", "metadata": {
                "uid": "00000000-0000-0000-0000-000000000021", "name": "default"
            }
        }],
    })
    result = parse_kubernetes_inventory_json(raw, cluster_id="cluster-typed-list")
    assert result.objects[0].kind == "Namespace"

