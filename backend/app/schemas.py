"""Request and response models for authentication, users, and analysis jobs."""

from datetime import datetime
from math import isfinite
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.roles import NORMAL_USER


class RegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=8, max_length=128)

    @field_validator("username")
    @classmethod
    def validate_username(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned.replace("_", "").isalnum():
            raise ValueError("Username may contain only letters, numbers, and underscores.")
        return cleaned.lower()


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)

    @field_validator("username")
    @classmethod
    def normalize_username(cls, value: str) -> str:
        return value.strip().lower()


class CreateUserRequest(RegisterRequest):
    role: Literal["administrator", "normal_user"] = NORMAL_USER


class UpdateUserRequest(BaseModel):
    role: Literal["administrator", "normal_user"] | None = None
    active: bool | None = None


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserResponse(BaseModel):
    id: str
    username: str
    role: str
    active: bool
    created_at: datetime
    updated_at: datetime


class AnalysisJobResponse(BaseModel):
    id: str
    submitted_by: str
    source_type: str
    filename: str
    file_size: int
    status: Literal["queued", "running", "completed", "failed"]
    created_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None
    summary: dict | None = None
    error_code: str | None = None
    error_message: str | None = None


class AlertStatusUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["open", "acknowledged", "resolved"]


DetectionRuleType = Literal["syn_port_scan", "syn_flood"]
DetectionRuleSeverity = Literal["critical", "high", "medium", "low"]


def validate_rule_conditions(rule_type: str, conditions: dict[str, Any]) -> dict[str, int | float]:
    """Validate the bounded parameter set for a built-in evaluator type."""
    if not isinstance(conditions, dict):
        raise ValueError("conditions must be an object")
    expected = {
        "syn_port_scan": {"min_ports", "window_seconds"},
        "syn_flood": {"min_packets", "window_seconds"},
    }.get(rule_type)
    if expected is None:
        raise ValueError("unsupported rule type")
    if set(conditions) != expected:
        raise ValueError("conditions contain missing or unsupported keys")

    threshold_name = "min_ports" if rule_type == "syn_port_scan" else "min_packets"
    threshold = conditions[threshold_name]
    maximum = 65_536 if rule_type == "syn_port_scan" else 1_000_000
    if type(threshold) is not int or not 2 <= threshold <= maximum:
        raise ValueError(f"{threshold_name} is outside the supported range")

    window = conditions["window_seconds"]
    if type(window) not in (int, float) or not isfinite(window) or not 0 < window <= 3600:
        raise ValueError("window_seconds is outside the supported range")
    return {threshold_name: threshold, "window_seconds": float(window)}


class _DetectionRuleRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=120)
    description: str = Field(min_length=1, max_length=500)
    severity: DetectionRuleSeverity
    conditions: dict[str, Any]

    @field_validator("name", "description", mode="before")
    @classmethod
    def normalize_required_text(cls, value: str) -> str:
        if isinstance(value, str):
            cleaned = value.strip()
            if not cleaned:
                raise ValueError("Value cannot be blank")
            return cleaned
        return value


class DetectionRuleCreateRequest(_DetectionRuleRequest):
    rule_type: DetectionRuleType
    enabled: bool = True

    @model_validator(mode="after")
    def validate_conditions_for_type(self):
        self.conditions = validate_rule_conditions(self.rule_type, self.conditions)
        return self


class DetectionRuleUpdateRequest(_DetectionRuleRequest):
    expected_version: str = Field(pattern=r"^\d+\.\d+\.\d+$", min_length=5, max_length=40)
    name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, min_length=1, max_length=500)
    severity: DetectionRuleSeverity | None = None
    conditions: dict[str, Any] | None = None
    enabled: bool | None = None

    @field_validator("name", "description", "severity", "conditions", "enabled", mode="before")
    @classmethod
    def reject_null_updates(cls, value):
        if value is None:
            raise ValueError("Null values are not accepted for rule updates")
        return value

    @model_validator(mode="after")
    def require_update_fields(self):
        if not (self.model_fields_set - {"expected_version"}):
            raise ValueError("At least one rule field must be supplied")
        return self


class DetectionRuleResponse(BaseModel):
    id: str
    rule_id: str
    rule_type: DetectionRuleType
    name: str
    description: str
    severity: DetectionRuleSeverity
    enabled: bool
    version: str
    conditions: dict[str, Any]
    created_at: datetime
    updated_at: datetime
    created_by: str
    updated_by: str
