"""Administrator-only detection rule configuration endpoints."""

import logging

from fastapi import APIRouter, Depends, status
from pymongo.errors import PyMongoError

from app.deps import get_current_admin
from app.detection.rule_registry import (
    DetectionRuleAuditPending,
    DetectionRuleConflict,
    DetectionRuleNotFound,
    DetectionRuleVersionConflict,
    create_detection_rule,
    get_detection_rule,
    list_detection_rules,
    relay_detection_rule_audit_intent,
    serialize_detection_rule,
    update_detection_rule,
)
from app.errors import raise_api_error
from app.schemas import DetectionRuleCreateRequest, DetectionRuleResponse, DetectionRuleUpdateRequest


router = APIRouter(prefix="/detection-rules", tags=["detection-rules"])
logger = logging.getLogger(__name__)


@router.get("", response_model=list[DetectionRuleResponse])
def list_rules(_admin: dict = Depends(get_current_admin)) -> list[dict]:
    return [serialize_detection_rule(rule) for rule in list_detection_rules()]


@router.get("/{rule_id}", response_model=DetectionRuleResponse)
def read_rule(rule_id: str, _admin: dict = Depends(get_current_admin)) -> dict:
    rule = get_detection_rule(rule_id)
    if rule is None:
        raise_api_error(status.HTTP_404_NOT_FOUND, "detection_rule_not_found", "Detection rule not found.")
    return serialize_detection_rule(rule)


@router.post("", response_model=DetectionRuleResponse, status_code=status.HTTP_201_CREATED)
def create_rule(
    payload: DetectionRuleCreateRequest,
    admin: dict = Depends(get_current_admin),
) -> dict:
    try:
        rule = create_detection_rule(payload.model_dump(), str(admin["_id"]))
    except DetectionRuleConflict:
        raise_api_error(status.HTTP_409_CONFLICT, "detection_rule_conflict", "The detection rule could not be created.")
    try:
        relay_detection_rule_audit_intent(rule["rule_id"])
    except PyMongoError as exc:
        # The rule and its audit intent were committed together. Return the
        # successful mutation; the recovery relay will retry the audit.
        logger.warning("Detection-rule audit relay deferred (%s).", type(exc).__name__)
    return serialize_detection_rule(rule)


@router.patch("/{rule_id}", response_model=DetectionRuleResponse)
def patch_rule(
    rule_id: str,
    payload: DetectionRuleUpdateRequest,
    admin: dict = Depends(get_current_admin),
) -> dict:
    changes = payload.model_dump(exclude_unset=True, exclude={"expected_version"})
    try:
        rule, effective_changes = update_detection_rule(
            rule_id,
            payload.expected_version,
            changes,
            str(admin["_id"]),
        )
    except DetectionRuleNotFound:
        raise_api_error(status.HTTP_404_NOT_FOUND, "detection_rule_not_found", "Detection rule not found.")
    except DetectionRuleVersionConflict:
        raise_api_error(
            status.HTTP_409_CONFLICT,
            "detection_rule_version_conflict",
            "The detection rule changed. Reload it before applying another update.",
        )
    except DetectionRuleAuditPending:
        raise_api_error(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "detection_rule_audit_pending",
            "A previous rule audit is being reconciled. Retry the update shortly.",
        )
    except ValueError:
        raise_api_error(status.HTTP_422_UNPROCESSABLE_CONTENT, "validation_error", "Invalid request input.")

    if effective_changes:
        try:
            relay_detection_rule_audit_intent(rule["rule_id"])
        except PyMongoError as exc:
            # The rule and its audit intent were committed together. Returning
            # success avoids misrepresenting a committed mutation as failed.
            logger.warning("Detection-rule audit relay deferred (%s).", type(exc).__name__)
    return serialize_detection_rule(rule)
