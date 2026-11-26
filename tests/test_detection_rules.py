from concurrent.futures import ThreadPoolExecutor

import pytest
from pymongo.errors import AutoReconnect

from app.audit import audit_events_collection, ensure_audit_indexes
from app.detection import rule_registry
from app.detection.engine import analyze_records
from app.detection.rule_registry import (
    create_detection_rule,
    detection_rules_collection,
    ensure_detection_rule_indexes,
    get_detection_rule,
    relay_detection_rule_audit_intent,
    seed_builtin_detection_rules,
)
from app.roles import ADMINISTRATOR, NORMAL_USER
from app.users import create_user


BASE = "/api/v1/detection-rules"
CREATE_BODY = {
    "rule_type": "syn_port_scan",
    "name": "Custom scan threshold",
    "description": "Detect a controlled port scan pattern.",
    "severity": "medium",
    "enabled": True,
    "conditions": {"min_ports": 12, "window_seconds": 45},
}


def _auth(token):
    return {"Authorization": f"Bearer {token}"}


def _token(client, username, password="Password123"):
    response = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert response.status_code == 200
    return response.json()["access_token"]


def _admin_token(client):
    create_user("rules-admin", "AdminPass123", role=ADMINISTRATOR)
    return _token(client, "rules-admin", "AdminPass123")


def _prepare_rules():
    ensure_audit_indexes()
    ensure_detection_rule_indexes()
    seed_builtin_detection_rules()


def _create(client, token, body=None):
    return client.post(BASE, headers=_auth(token), json=body or CREATE_BODY)


def test_app_schema_import_and_startup(client):
    from app.main import app
    from app.schemas import DetectionRuleCreateRequest, DetectionRuleUpdateRequest

    assert app is not None
    assert DetectionRuleCreateRequest.model_validate(CREATE_BODY).conditions["window_seconds"] == 45.0
    assert DetectionRuleUpdateRequest.model_validate({"expected_version": "1.0.0", "enabled": False}).enabled is False


def test_admin_access_to_all_four_endpoints(client):
    _prepare_rules()
    token = _admin_token(client)
    assert client.get(BASE, headers=_auth(token)).status_code == 200
    assert client.get(f"{BASE}/SIG-NET-001", headers=_auth(token)).status_code == 200
    created = _create(client, token)
    assert created.status_code == 201
    updated = client.patch(
        f"{BASE}/{created.json()['rule_id']}", headers=_auth(token),
        json={"expected_version": "1.0.0", "enabled": False},
    )
    assert updated.status_code == 200
    assert updated.json()["version"] == "1.0.1"


@pytest.mark.parametrize("method,path,body", [
    ("get", BASE, None),
    ("get", f"{BASE}/SIG-NET-001", None),
    ("post", BASE, CREATE_BODY),
    ("patch", f"{BASE}/SIG-NET-001", {"expected_version": "1.0.0", "enabled": False}),
])
def test_rule_endpoints_require_authentication(client, method, path, body):
    _prepare_rules()
    response = getattr(client, method)(path, json=body) if body is not None else getattr(client, method)(path)
    assert response.status_code == 401


@pytest.mark.parametrize("method,path,body", [
    ("get", BASE, None),
    ("get", f"{BASE}/SIG-NET-001", None),
    ("post", BASE, CREATE_BODY),
    ("patch", f"{BASE}/SIG-NET-001", {"expected_version": "1.0.0", "enabled": False}),
])
def test_normal_user_is_denied_all_rule_management_endpoints(client, method, path, body):
    _prepare_rules()
    create_user("rules-user", "Password123", role=NORMAL_USER)
    token = _token(client, "rules-user")
    response = getattr(client, method)(path, headers=_auth(token), json=body) if body is not None else getattr(client, method)(path, headers=_auth(token))
    assert response.status_code == 403


def test_builtin_seeding_matches_independent_defaults_and_is_insert_only(client):
    _prepare_rules()
    expected = {
        "SIG-NET-001": {
            "rule_type": "syn_port_scan", "name": "TCP SYN port scan pattern",
            "description": "A source sent SYN-only probes to at least 10 distinct TCP ports on one destination within 60 seconds.",
            "severity": "high", "enabled": True,
            "conditions": {"min_ports": 10, "window_seconds": 60.0}, "version": "1.0.0",
        },
        "SIG-NET-002": {
            "rule_type": "syn_flood", "name": "High-rate TCP SYN burst",
            "description": "A source sent at least 100 SYN-only packets to one TCP service endpoint within one second.",
            "severity": "high", "enabled": True,
            "conditions": {"min_packets": 100, "window_seconds": 1.0}, "version": "1.0.0",
        },
    }
    rules = detection_rules_collection()
    for rule_id, values in expected.items():
        stored = rules.find_one({"rule_id": rule_id})
        assert stored is not None
        for key, value in values.items():
            assert stored[key] == value
    rules.update_one({"rule_id": "SIG-NET-001"}, {"$set": {"name": "Admin customization", "enabled": False}})
    seed_builtin_detection_rules()
    preserved = rules.find_one({"rule_id": "SIG-NET-001"})
    assert preserved["name"] == "Admin customization"
    assert preserved["enabled"] is False


def test_create_persists_rule_and_audit_intent(client):
    token = _admin_token(client)
    response = _create(client, token)
    assert response.status_code == 201
    stored = get_detection_rule(response.json()["rule_id"])
    assert stored["conditions"] == {"min_ports": 12, "window_seconds": 45.0}
    assert stored["pending_audit"]["delivered"] is True
    event = audit_events_collection().find_one({"event_id": stored["pending_audit"]["event_id"]})
    assert event["action"] == "create_detection_rule"
    assert event["safe_metadata"]["conditions"] == stored["conditions"]


@pytest.mark.parametrize("field,invalid", [
    ("name", "N" * 121),
    ("description", "D" * 501),
    ("name", "   "),
    ("description", "  "),
    ("severity", "urgent"),
    ("conditions", {"min_ports": 1, "window_seconds": 10}),
    ("conditions", {"min_ports": 5, "window_seconds": 0}),
    ("conditions", {"min_ports": 5, "window_seconds": 10, "expression": "x"}),
    ("unexpected", "nope"),
])
def test_create_rejects_invalid_rule_definitions(client, field, invalid):
    token = _admin_token(client)
    body = {**CREATE_BODY, field: invalid}
    assert _create(client, token, body).status_code == 422


def test_patch_trims_values_and_enforces_text_length_boundaries(client):
    _prepare_rules()
    token = _admin_token(client)
    boundary_name = "N" * 120
    boundary_description = "D" * 500
    accepted = client.patch(f"{BASE}/SIG-NET-001", headers=_auth(token), json={
        "expected_version": "1.0.0", "name": f" {boundary_name} ",
        "description": f" {boundary_description} ",
    })
    assert accepted.status_code == 200
    assert accepted.json()["name"] == boundary_name
    assert accepted.json()["description"] == boundary_description
    assert client.patch(f"{BASE}/SIG-NET-001", headers=_auth(token), json={
        "expected_version": "1.0.1", "name": "X" * 121,
    }).status_code == 422
    assert client.patch(f"{BASE}/SIG-NET-001", headers=_auth(token), json={
        "expected_version": "1.0.1", "description": "Y" * 501,
    }).status_code == 422
    assert client.patch(f"{BASE}/SIG-NET-001", headers=_auth(token), json={
        "expected_version": "1.0.1", "name": "  ",
    }).status_code == 422
    assert client.patch(f"{BASE}/SIG-NET-001", headers=_auth(token), json={
        "expected_version": "1.0.1", "conditions": {"min_ports": 1, "window_seconds": 10},
    }).status_code == 422
    assert client.patch(f"{BASE}/SIG-NET-001", headers=_auth(token), json={
        "expected_version": "1.0.1", "rule_type": "arbitrary_expression",
    }).status_code == 422


def test_version_increment_stale_conflict_and_noop_audit_behavior(client):
    _prepare_rules()
    token = _admin_token(client)
    path = f"{BASE}/SIG-NET-001"
    updated = client.patch(path, headers=_auth(token), json={"expected_version": "1.0.0", "enabled": False})
    assert updated.status_code == 200 and updated.json()["version"] == "1.0.1"
    event_count = audit_events_collection().count_documents({"target_id": "SIG-NET-001"})
    noop = client.patch(path, headers=_auth(token), json={"expected_version": "1.0.1", "enabled": False})
    assert noop.status_code == 200 and noop.json()["version"] == "1.0.1"
    assert audit_events_collection().count_documents({"target_id": "SIG-NET-001"}) == event_count
    stale = client.patch(path, headers=_auth(token), json={"expected_version": "1.0.0", "enabled": True})
    assert stale.status_code == 409


def test_concurrent_updates_with_same_expected_version_have_one_winner(client):
    _prepare_rules()
    token = _admin_token(client)
    path = f"{BASE}/SIG-NET-001"

    def update(name):
        return client.patch(path, headers=_auth(token), json={"expected_version": "1.0.0", "name": name})

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(update, ["Concurrent update A", "Concurrent update B"]))
    assert sorted(response.status_code for response in results) == [200, 409]
    assert get_detection_rule("SIG-NET-001")["version"] == "1.0.1"


def test_response_and_audit_after_metadata_match_atomic_document(client):
    _prepare_rules()
    token = _admin_token(client)
    response = client.patch(f"{BASE}/SIG-NET-001", headers=_auth(token), json={
        "expected_version": "1.0.0", "name": "Updated exact name", "enabled": False,
    })
    assert response.status_code == 200
    body = response.json()
    stored = get_detection_rule("SIG-NET-001")
    event = audit_events_collection().find_one({"event_id": stored["pending_audit"]["event_id"]})
    assert body["name"] == stored["name"] == "Updated exact name"
    assert body["enabled"] == stored["enabled"] is False
    assert body["version"] == stored["version"] == "1.0.1"
    assert event["safe_metadata"]["new_version"] == body["version"]
    assert event["safe_metadata"]["changes"] == {
        "name": {"before": "TCP SYN port scan pattern", "after": "Updated exact name"},
        "enabled": {"before": True, "after": False},
    }


def test_audit_intent_retry_is_idempotent_after_upsert_before_ack(client, monkeypatch):
    _prepare_rules()
    rule = create_detection_rule(CREATE_BODY, "actor-1")
    original = rule_registry.record_audit_event
    first = True

    def crash_after_upsert(*args, **kwargs):
        nonlocal first
        result = original(*args, **kwargs)
        if first:
            first = False
            raise AutoReconnect("simulated interruption after audit upsert")
        return result

    monkeypatch.setattr(rule_registry, "record_audit_event", crash_after_upsert)
    with pytest.raises(AutoReconnect):
        relay_detection_rule_audit_intent(rule["rule_id"])
    pending = get_detection_rule(rule["rule_id"])
    assert pending["pending_audit"]["delivered"] is False
    assert relay_detection_rule_audit_intent(rule["rule_id"]) is True
    assert relay_detection_rule_audit_intent(rule["rule_id"]) is False
    assert audit_events_collection().count_documents({"event_id": pending["pending_audit"]["event_id"]}) == 1
    assert get_detection_rule(rule["rule_id"])["pending_audit"]["delivered"] is True


def test_audit_relay_reconstructs_metadata_after_mutation_checkpoint_failure(client, monkeypatch):
    _prepare_rules()
    collection = detection_rules_collection()
    original_update = collection.update_one
    fail_once = True

    def interrupt_metadata_enrichment(query, update, *args, **kwargs):
        nonlocal fail_once
        if "pending_audit.safe_metadata" in update.get("$set", {}) and fail_once:
            fail_once = False
            raise AutoReconnect("simulated interruption after rule mutation")
        return original_update(query, update, *args, **kwargs)

    monkeypatch.setattr(collection, "update_one", interrupt_metadata_enrichment)
    updated, changes = rule_registry.update_detection_rule(
        "SIG-NET-001", "1.0.0", {"name": "Recover metadata"}, "actor-3"
    )
    assert updated["version"] == "1.0.1"
    assert "after" not in updated["pending_audit"]["safe_metadata"]["changes"]["name"]
    assert changes["name"]["after"] == "Recover metadata"
    event_id = updated["pending_audit"]["event_id"]
    assert relay_detection_rule_audit_intent("SIG-NET-001")
    event = audit_events_collection().find_one({"event_id": event_id})
    assert event["safe_metadata"]["changes"]["name"] == {
        "before": "TCP SYN port scan pattern", "after": "Recover metadata",
    }


def test_startup_relay_reconciles_pending_intents_and_duplicate_delivery(client):
    _prepare_rules()
    rule = create_detection_rule(CREATE_BODY, "actor-2")
    assert rule_registry.relay_next_pending_rule_audit_intent()
    event_id = rule["pending_audit"]["event_id"]
    assert not relay_detection_rule_audit_intent(rule["rule_id"])
    assert audit_events_collection().count_documents({"event_id": event_id}) == 1


def test_update_audit_failure_does_not_hide_committed_rule_change(client, monkeypatch):
    _prepare_rules()
    token = _admin_token(client)

    def fail_relay(_rule_id):
        raise AutoReconnect("simulated temporary audit outage")

    monkeypatch.setattr("app.api.detection_rules.relay_detection_rule_audit_intent", fail_relay)
    response = client.patch(f"{BASE}/SIG-NET-001", headers=_auth(token), json={
        "expected_version": "1.0.0", "enabled": False,
    })
    assert response.status_code == 200
    stored = get_detection_rule("SIG-NET-001")
    assert stored["enabled"] is False and stored["version"] == "1.0.1"
    assert stored["pending_audit"]["delivered"] is False


def test_unreconciled_prior_audit_prevents_overwriting_pending_intent(client, monkeypatch):
    _prepare_rules()
    token = _admin_token(client)
    first = client.patch(f"{BASE}/SIG-NET-001", headers=_auth(token), json={
        "expected_version": "1.0.0", "enabled": False,
    })
    assert first.status_code == 200
    original_version = get_detection_rule("SIG-NET-001")["version"]
    detection_rules_collection().update_one(
        {"rule_id": "SIG-NET-001"}, {"$set": {"pending_audit.delivered": False}}
    )

    def fail_relay(_rule_id):
        raise AutoReconnect("simulated audit database outage")

    monkeypatch.setattr(rule_registry, "relay_detection_rule_audit_intent", fail_relay)
    with pytest.raises(AutoReconnect):
        rule_registry.update_detection_rule(
            "SIG-NET-001", original_version, {"severity": "critical"}, "another-admin"
        )
    preserved = get_detection_rule("SIG-NET-001")
    assert preserved["version"] == original_version
    assert preserved["severity"] == "high"
    assert preserved["pending_audit"]["delivered"] is False


def test_existing_signature_detection_behavior_is_unchanged():
    records = [
        {"timestamp": float(index), "length": 60, "src_ip": "198.51.100.10",
         "dst_ip": "203.0.113.20", "src_port": 41000 + index, "dst_port": 20 + index,
         "protocol": "tcp", "tcp_flags": "S"}
        for index in range(10)
    ]
    _features, findings = analyze_records(records)
    assert [finding["rule_id"] for finding in findings] == ["SIG-NET-001"]
    assert findings[0]["severity"] == "high"
