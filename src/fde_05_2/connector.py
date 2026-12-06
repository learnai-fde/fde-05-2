"""Enterprise webhook verification, SSO-to-RBAC mapping, and schema-drift normalization."""

from __future__ import annotations

import hashlib
import hmac
import json
from pydantic import ValidationError

from fde_05_2.schemas import (
    ConnectorSyncResult,
    DeadLetterRecord,
    NormalizedShipmentEvent,
    RbacScope,
    SsoPrincipal,
    WebhookDelivery,
)

GROUP_TO_SCOPES: dict[str, set[RbacScope]] = {
    "nw-dispatch-ops": {"shipments:read", "shipments:ingest"},
    "nw-warehouse-service": {"shipments:ingest"},
    "nw-finance-approvers": {"shipments:read", "credits:approve"},
    "nw-readonly-audit": {"shipments:read"},
}

SEVERITY_ALIASES: dict[str, str] = {
    "low": "low",
    "minor": "low",
    "med": "medium",
    "medium": "medium",
    "warn": "medium",
    "high": "high",
    "critical": "high",
    "urgent": "high",
}


def compute_webhook_signature(secret: str, timestamp_unix: int, raw_body: str) -> str:
    """Compute hex HMAC-SHA256 over '{timestamp_unix}.{raw_body}'."""
    if not secret.strip():
        raise ValueError("signing secret must not be blank")
    signed_payload = f"{timestamp_unix}.{raw_body}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()


def verify_webhook_signature(
    delivery: WebhookDelivery,
    secret: str,
    now_unix: int,
    max_age_seconds: int = 300,
) -> tuple[bool, str, str]:
    """Verify replay window and constant-time HMAC-SHA256 signature."""
    if max_age_seconds < 1:
        raise ValueError("max_age_seconds must be at least 1")

    age = abs(now_unix - delivery.timestamp_unix)
    if age > max_age_seconds:
        return (
            False,
            "stale_timestamp",
            f"Timestamp age {age}s exceeds max allowed {max_age_seconds}s",
        )

    expected = compute_webhook_signature(secret, delivery.timestamp_unix, delivery.raw_body)
    if not hmac.compare_digest(expected, delivery.signature_hex.strip().lower()):
        return False, "invalid_signature", "HMAC-SHA256 signature mismatch"

    return True, "ok", "verified"


def map_sso_to_rbac_scopes(principal: SsoPrincipal) -> set[RbacScope]:
    """Resolve internal RBAC scopes from external SSO/IdP groups."""
    scopes: set[RbacScope] = set()
    for group in principal.groups:
        scopes.update(GROUP_TO_SCOPES.get(group, set()))
    return scopes


def normalize_shipment_payload(
    raw_body: str,
    tenant_id: str,
) -> NormalizedShipmentEvent:
    """Parse JSON and normalize drifted CRM/warehouse field aliases into canonical schema."""
    try:
        parsed = json.loads(raw_body)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON payload: {exc.msg}") from exc

    if not isinstance(parsed, dict):
        raise ValueError("Webhook payload JSON must be an object")

    event_id = parsed.get("event_id") or parsed.get("eventId") or parsed.get("id")
    shipment_id = (
        parsed.get("shipment_id")
        or parsed.get("shipmentId")
        or parsed.get("tracking_number")
    )
    hold_code = (
        parsed.get("hold_code")
        or parsed.get("holdCode")
        or parsed.get("exception_code")
    )
    raw_severity = str(parsed.get("severity") or parsed.get("priority") or "").strip().lower()
    normalized_severity = SEVERITY_ALIASES.get(raw_severity)
    source_system = parsed.get("source_system") or parsed.get("source") or "warehouse-webhook"

    if not isinstance(event_id, str) or not isinstance(shipment_id, str) or not isinstance(hold_code, str):
        raise ValueError("Missing required string identifiers (event_id, shipment_id, hold_code)")
    if normalized_severity is None:
        raise ValueError(f"Unrecognized severity value: {raw_severity!r}")
    if not isinstance(source_system, str):
        raise ValueError("source_system must be a string")

    return NormalizedShipmentEvent(
        event_id=event_id,
        tenant_id=tenant_id,
        shipment_id=shipment_id,
        hold_code=hold_code,
        severity=normalized_severity,  # type: ignore[arg-type]
        source_system=source_system,
    )


def process_webhook_batch(
    deliveries: list[WebhookDelivery],
    signing_secret: str,
    now_unix: int,
    seen_event_ids: set[str] | None = None,
    max_age_seconds: int = 300,
) -> ConnectorSyncResult:
    """Authenticate, authorize, deduplicate, and normalize a batch of webhook deliveries."""
    processed_ids = seen_event_ids if seen_event_ids is not None else set()
    processed_events: list[NormalizedShipmentEvent] = []
    duplicate_event_ids: list[str] = []
    dead_letters: list[DeadLetterRecord] = []

    for delivery in deliveries:
        sig_ok, category, detail = verify_webhook_signature(
            delivery,
            secret=signing_secret,
            now_unix=now_unix,
            max_age_seconds=max_age_seconds,
        )
        if not sig_ok:
            dead_letters.append(
                DeadLetterRecord(
                    delivery_id=delivery.delivery_id,
                    category=category,  # type: ignore[arg-type]
                    retryable=False,
                    detail=detail,
                )
            )
            continue

        scopes = map_sso_to_rbac_scopes(delivery.principal)
        if "shipments:ingest" not in scopes:
            dead_letters.append(
                DeadLetterRecord(
                    delivery_id=delivery.delivery_id,
                    category="unauthorized_role",
                    retryable=False,
                    detail=f"Subject '{delivery.principal.subject}' lacks 'shipments:ingest' scope",
                )
            )
            continue

        if delivery.simulated_transient_failure:
            dead_letters.append(
                DeadLetterRecord(
                    delivery_id=delivery.delivery_id,
                    category="transient_upstream_error",
                    retryable=True,
                    detail="Simulated downstream warehouse timeout; schedule backoff retry",
                )
            )
            continue

        try:
            normalized = normalize_shipment_payload(
                delivery.raw_body,
                tenant_id=delivery.principal.tenant_id,
            )
        except (ValueError, ValidationError) as exc:
            dead_letters.append(
                DeadLetterRecord(
                    delivery_id=delivery.delivery_id,
                    category="malformed_payload",
                    retryable=False,
                    detail=str(exc),
                )
            )
            continue

        if normalized.event_id in processed_ids:
            duplicate_event_ids.append(normalized.event_id)
            continue

        processed_ids.add(normalized.event_id)
        processed_events.append(normalized)

    return ConnectorSyncResult(
        processed_events=processed_events,
        duplicate_event_ids=duplicate_event_ids,
        dead_letters=dead_letters,
        total_deliveries=len(deliveries),
    )
