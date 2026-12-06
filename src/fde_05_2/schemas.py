"""Strict Pydantic v2 schemas for webhooks, SSO/RBAC mapping, and payload normalization."""

from __future__ import annotations

from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

RbacScope = Literal["shipments:read", "shipments:ingest", "credits:approve"]
SeverityLevel = Literal["low", "medium", "high"]
FailureCategory = Literal[
    "invalid_signature",
    "stale_timestamp",
    "future_timestamp",
    "unauthorized_role",
    "malformed_payload",
    "transient_upstream_error",
]


def _require_non_blank(value: str, field_name: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_name} must not be blank")
    return cleaned


def _require_non_negative_int(value: int, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{field_name} must be a non-negative integer")
    return value


class SsoPrincipal(BaseModel):
    """Identity claims already validated by the trusted ingress/SSO middleware."""

    model_config = ConfigDict(extra="forbid", strict=True)

    subject: str = Field(min_length=1)
    tenant_id: str = Field(min_length=1)
    groups: list[str] = Field(default_factory=list)

    @field_validator("subject", "tenant_id")
    @classmethod
    def _validate_ids(cls, value: str, info) -> str:
        return _require_non_blank(value, info.field_name)

    @field_validator("groups")
    @classmethod
    def _validate_groups(cls, values: list[str]) -> list[str]:
        return [_require_non_blank(item, "groups") for item in values]


class WebhookDelivery(BaseModel):
    """Raw incoming webhook envelope before signature and schema validation."""

    model_config = ConfigDict(extra="forbid", strict=True)

    delivery_id: str = Field(min_length=1)
    timestamp_unix: int
    signature_hex: str = Field(min_length=1)
    raw_body: str = Field(min_length=1)
    principal: SsoPrincipal
    simulated_transient_failure: bool = False

    @field_validator("delivery_id", "signature_hex", "raw_body")
    @classmethod
    def _validate_strings(cls, value: str, info) -> str:
        return _require_non_blank(value, info.field_name)

    @field_validator("timestamp_unix")
    @classmethod
    def _validate_ts(cls, value: int) -> int:
        return _require_non_negative_int(value, "timestamp_unix")


class NormalizedShipmentEvent(BaseModel):
    """Canonical internal shipment exception event after schema-drift normalization."""

    model_config = ConfigDict(extra="forbid", strict=True)

    event_id: str = Field(min_length=1)
    tenant_id: str = Field(min_length=1)
    shipment_id: str = Field(min_length=1)
    hold_code: str = Field(min_length=1)
    severity: SeverityLevel
    source_system: str = Field(default="warehouse-webhook", min_length=1)

    @field_validator("event_id", "tenant_id", "shipment_id", "hold_code", "source_system")
    @classmethod
    def _validate_fields(cls, value: str, info) -> str:
        return _require_non_blank(value, info.field_name)


class DeadLetterRecord(BaseModel):
    """Quarantined webhook event with retry classification."""

    model_config = ConfigDict(extra="forbid", strict=True)

    delivery_id: str = Field(min_length=1)
    category: FailureCategory
    retryable: bool
    detail: str = Field(min_length=1)

    @field_validator("delivery_id", "detail")
    @classmethod
    def _validate_dlq_strings(cls, value: str, info) -> str:
        return _require_non_blank(value, info.field_name)


class ConnectorSyncResult(BaseModel):
    """Summary of a processed webhook batch."""

    model_config = ConfigDict(extra="forbid", strict=True)

    processed_events: list[NormalizedShipmentEvent] = Field(default_factory=list)
    duplicate_event_keys: list[tuple[str, str]] = Field(default_factory=list)
    dead_letters: list[DeadLetterRecord] = Field(default_factory=list)
    total_deliveries: int = Field(ge=0)

    @model_validator(mode="after")
    def _validate_counts(self):
        accounted = (
            len(self.processed_events)
            + len(self.duplicate_event_keys)
            + len(self.dead_letters)
        )
        if accounted != self.total_deliveries:
            raise ValueError("total_deliveries must equal processed + duplicate + dead_letters")
        return self
