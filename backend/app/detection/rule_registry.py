"""MongoDB persistence for Administrator-managed signature configurations."""

from datetime import datetime, timezone
import re
from uuid import uuid4

from pymongo import ReturnDocument
from pymongo.collection import Collection
from pymongo.errors import DuplicateKeyError, PyMongoError

from app.audit import record_audit_event
from app.database import get_database
from app.schemas import validate_rule_conditions


BUILTIN_DETECTION_RULES = (
    {
        "rule_id": "SIG-NET-001",
        "rule_type": "syn_port_scan",
        "name": "TCP SYN port scan pattern",
        "description": "A source sent SYN-only probes to at least 10 distinct TCP ports on one destination within 60 seconds.",
        "severity": "high",
        "enabled": True,
        "version": "1.0.0",
        "conditions": {"min_ports": 10, "window_seconds": 60.0},
        "schema_version": 1,
    },
    {
        "rule_id": "SIG-NET-002",
        "rule_type": "syn_flood",
        "name": "High-rate TCP SYN burst",
        "description": "A source sent at least 100 SYN-only packets to one TCP service endpoint within one second.",
        "severity": "high",
        "enabled": True,
        "version": "1.0.0",
        "conditions": {"min_packets": 100, "window_seconds": 1.0},
        "schema_version": 1,
    },
)


class DetectionRuleNotFound(Exception):
    pass


class DetectionRuleVersionConflict(Exception):
    pass


class DetectionRuleConflict(Exception):
    pass


class DetectionRuleAuditPending(Exception):
    """An older durable audit intent could not be reconciled safely."""


def detection_rules_collection() -> Collection:
    return get_database()["detection_rules"]


def ensure_detection_rule_indexes() -> None:
    collection = detection_rules_collection()
    collection.create_index("rule_id", unique=True, name="detection_rules_rule_id_unique")
    collection.create_index(
        [("enabled", 1), ("rule_type", 1)],
        name="detection_rules_enabled_type",
    )


def seed_builtin_detection_rules() -> None:
    """Insert built-in configurations only when their stable IDs are absent."""
    collection = detection_rules_collection()
    timestamp = datetime.now(timezone.utc)
    for definition in BUILTIN_DETECTION_RULES:
        document = {
            **definition,
            "created_at": timestamp,
            "updated_at": timestamp,
            "created_by": "system",
            "updated_by": "system",
        }
        try:
            collection.update_one(
                {"rule_id": definition["rule_id"]},
                {"$setOnInsert": document},
                upsert=True,
            )
        except DuplicateKeyError:
            # Another startup may have inserted this built-in concurrently.
            if collection.find_one({"rule_id": definition["rule_id"]}) is None:
                raise


def list_detection_rules() -> list[dict]:
    return list(detection_rules_collection().find().sort("rule_id", 1))


def get_detection_rule(rule_id: str) -> dict | None:
    return detection_rules_collection().find_one({"rule_id": rule_id})


def create_detection_rule(payload: dict, actor_id: str) -> dict:
    conditions = validate_rule_conditions(payload["rule_type"], payload["conditions"])
    timestamp = datetime.now(timezone.utc)
    rule_id = f"CUSTOM-{uuid4().hex.upper()}"
    event_id = f"detection-rule:create:{rule_id}:1.0.0"
    safe_metadata = {
        "rule_type": payload["rule_type"],
        "version": "1.0.0",
        "conditions": conditions,
        "enabled": payload["enabled"],
    }
    document = {
        **payload,
        "rule_id": rule_id,
        "version": "1.0.0",
        "conditions": conditions,
        "created_at": timestamp,
        "updated_at": timestamp,
        "created_by": actor_id,
        "updated_by": actor_id,
        "schema_version": 1,
        "pending_audit": {
            "event_id": event_id,
            "action": "create_detection_rule",
            "actor_id": actor_id,
            "target_type": "detection_rule",
            "target_id": rule_id,
            "outcome": "success",
            "occurred_at": timestamp,
            "safe_metadata": safe_metadata,
            "delivered": False,
        },
    }
    try:
        result = detection_rules_collection().insert_one(document)
    except DuplicateKeyError as exc:
        raise DetectionRuleConflict() from exc
    document["_id"] = result.inserted_id
    return document


def _next_rule_version(version: str) -> str:
    match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", version)
    if match is None:
        raise ValueError("Stored detection rule version is invalid")
    major, minor, patch = (int(part) for part in match.groups())
    return f"{major}.{minor}.{patch + 1}"


def update_detection_rule(
    rule_id: str,
    expected_version: str,
    changes: dict,
    actor_id: str,
) -> tuple[dict, dict]:
    collection = detection_rules_collection()
    current = collection.find_one({"rule_id": rule_id})
    if current is None:
        raise DetectionRuleNotFound()
    if current.get("version") != expected_version:
        raise DetectionRuleVersionConflict()

    allowed_fields = {"name", "description", "severity", "conditions", "enabled"}
    if set(changes) - allowed_fields:
        raise ValueError("Unsupported detection rule update field")
    if "conditions" in changes:
        changes["conditions"] = validate_rule_conditions(current["rule_type"], changes["conditions"])

    effective_changes = {
        key: value for key, value in changes.items()
        if current.get(key) != value
    }
    if not effective_changes:
        return current, {}

    previous = {key: current.get(key) for key in effective_changes}
    next_version = _next_rule_version(expected_version)
    timestamp = datetime.now(timezone.utc)
    event_id = f"detection-rule:update:{rule_id}:{next_version}"
    intent = {
        "event_id": event_id,
        "action": "update_detection_rule",
        "actor_id": actor_id,
        "target_type": "detection_rule",
        "target_id": rule_id,
        "outcome": "success",
        "occurred_at": timestamp,
        "safe_metadata": {
            "previous_version": expected_version,
            "new_version": next_version,
            "changes": {
                key: {"before": previous[key]} for key in effective_changes
            },
        },
        "delivered": False,
    }
    # A rule has a single bounded intent slot. Never replace an undelivered
    # event: reconcile it before the next effective mutation.
    if current.get("pending_audit", {}).get("delivered") is False:
        relay_detection_rule_audit_intent(rule_id)
        current = collection.find_one({"rule_id": rule_id})
        if current is None:
            raise DetectionRuleNotFound()
        if current.get("version") != expected_version:
            raise DetectionRuleVersionConflict()
        if current.get("pending_audit", {}).get("delivered") is False:
            raise DetectionRuleAuditPending()

    updated = collection.find_one_and_update(
        {"rule_id": rule_id, "version": expected_version},
        {"$set": {
            **effective_changes,
            "version": next_version,
            "updated_at": timestamp,
            "updated_by": actor_id,
            "pending_audit": intent,
        }},
        return_document=ReturnDocument.AFTER,
    )
    if updated is None:
        latest = collection.find_one({"rule_id": rule_id})
        if latest is None:
            raise DetectionRuleNotFound()
        raise DetectionRuleVersionConflict()
    effective = {
        key: {"before": previous[key], "after": updated[key]}
        for key in effective_changes
    }
    metadata = {
        "previous_version": expected_version,
        "new_version": updated["version"],
        "changes": effective,
    }
    # Enrich the durable intent from the exact atomic AFTER document. If this
    # write fails, the relay reconstructs the same metadata from the document.
    try:
        collection.update_one(
            {"rule_id": rule_id, "version": updated["version"], "pending_audit.event_id": event_id},
            {"$set": {"pending_audit.safe_metadata": metadata}},
        )
        updated["pending_audit"]["safe_metadata"] = metadata
    except PyMongoError:
        # Mutation and minimal durable intent already committed. Do not turn
        # this into an apparent mutation failure; startup relay can reconcile.
        pass
    return updated, effective


def relay_detection_rule_audit_intent(rule_id: str) -> bool:
    collection = detection_rules_collection()
    rule = collection.find_one({"rule_id": rule_id})
    intent = (rule or {}).get("pending_audit")
    if not intent or intent.get("delivered") is True:
        return False
    metadata = intent.get("safe_metadata") or {}
    if intent["action"] == "update_detection_rule" and any(
        "after" not in item for item in metadata.get("changes", {}).values()
    ):
        changes = {
            key: {**item, "after": rule[key]}
            for key, item in metadata["changes"].items()
        }
        metadata = {**metadata, "changes": changes}
        collection.update_one(
            {"rule_id": rule_id, "pending_audit.event_id": intent["event_id"]},
            {"$set": {"pending_audit.safe_metadata": metadata}},
        )
    record_audit_event(
        intent["actor_id"],
        intent["action"],
        intent["target_type"],
        intent["target_id"],
        intent["outcome"],
        metadata,
        event_id=intent["event_id"],
        occurred_at=intent["occurred_at"],
    )
    collection.update_one(
        {"rule_id": rule_id, "pending_audit.event_id": intent["event_id"]},
        {"$set": {"pending_audit.delivered": True}},
    )
    return True


def relay_next_pending_rule_audit_intent() -> bool:
    # Every intent is explicitly initialized false; matching exactly avoids
    # MongoDB's `$ne` semantics, which also match seeded documents with no intent.
    rule = detection_rules_collection().find_one({"pending_audit.delivered": False})
    if rule is None:
        return False
    return relay_detection_rule_audit_intent(rule["rule_id"])


def serialize_detection_rule(document: dict) -> dict:
    return {
        "id": str(document["_id"]),
        "rule_id": document["rule_id"],
        "rule_type": document["rule_type"],
        "name": document["name"],
        "description": document["description"],
        "severity": document["severity"],
        "enabled": document["enabled"],
        "version": document["version"],
        "conditions": document["conditions"],
        "created_at": document["created_at"],
        "updated_at": document["updated_at"],
        "created_by": document["created_by"],
        "updated_by": document["updated_by"],
    }
