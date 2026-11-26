"""Security-relevant audit events without secrets or payloads."""

from datetime import datetime, timezone

from pymongo.collection import Collection
from pymongo.errors import DuplicateKeyError

from app.database import get_database


def audit_events_collection() -> Collection:
    return get_database()["audit_events"]


def ensure_audit_indexes() -> None:
    """Index optional idempotency keys used by durable audit relays."""
    audit_events_collection().create_index(
        "event_id",
        unique=True,
        sparse=True,
        name="audit_event_id_unique",
    )


def record_audit_event(
    actor_id: str | None,
    action: str,
    target_type: str,
    target_id: str | None,
    outcome: str,
    safe_metadata: dict | None = None,
    *,
    event_id: str | None = None,
    occurred_at: datetime | None = None,
) -> None:
    event = {
        "actor_id": actor_id,
        "action": action,
        "target_type": target_type,
        "target_id": target_id,
        "occurred_at": occurred_at or datetime.now(timezone.utc),
        "outcome": outcome,
        "safe_metadata": safe_metadata or {},
    }
    collection = audit_events_collection()
    if event_id is None:
        collection.insert_one(event)
        return

    event["event_id"] = event_id
    try:
        collection.update_one(
            {"event_id": event_id},
            {"$setOnInsert": event},
            upsert=True,
        )
    except DuplicateKeyError:
        # Concurrent relay attempts may race to insert the same stable event.
        if collection.find_one({"event_id": event_id}) is None:
            raise
