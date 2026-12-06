"""Enterprise webhook verification, SSO-to-RBAC mapping, and schema-drift normalization.

The principal must come from trusted middleware after independent IdP token validation.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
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


def compute_webhook_signature(
    secret: str,
    timestamp_unix: int,
    raw_body: str,
    principal: SsoPrincipal,
) -> str:
    """Sign the timestamp, raw body, and trusted identity context as one envelope.

    The ingress gateway must validate the IdP token before constructing principal.
    This teaching HMAC binds that verified context to the webhook envelope.
    """
    if not secret.strip():
        raise ValueError("signing secret must not be blank")
    if isinstance(timestamp_unix, bool) or not isinstance(timestamp_unix, int) or timestamp_unix < 0:
        raise ValueError("timestamp_unix must be a non-negative integer")
    # Serialize one structured envelope. Delimiter concatenation can create
    # ambiguous boundaries when the raw body contains delimiter-like text.
    signed_envelope = {
        "timestamp_unix": timestamp_unix,
        "raw_body": raw_body,
        "principal": {
            "subject": principal.subject,
            "tenant_id": principal.tenant_id,
            "groups": sorted(principal.groups),
        },
    }
    signed_payload = json.dumps(
        signed_envelope,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    return hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()


def verify_webhook_signature(
    delivery: WebhookDelivery,
    secret: str,
    now_unix: int,
    max_age_seconds: int = 300,
    max_future_skew_seconds: int = 30,
) -> tuple[bool, str, str]:
    """Verify signed envelope integrity and enforce past-age/future-skew limits."""
    if isinstance(max_age_seconds, bool) or not isinstance(max_age_seconds, int) or max_age_seconds < 1:
        raise ValueError("max_age_seconds must be a positive integer")
    if (
        isinstance(max_future_skew_seconds, bool)
        or not isinstance(max_future_skew_seconds, int)
        or max_future_skew_seconds < 0
    ):
        raise ValueError("max_future_skew_seconds must be a non-negative integer")
    if isinstance(now_unix, bool) or not isinstance(now_unix, int) or now_unix < 0:
        raise ValueError("now_unix must be a non-negative integer")

    age = now_unix - delivery.timestamp_unix
    if age < -max_future_skew_seconds:
        return (
            False,
            "future_timestamp",
            f"Timestamp is {-age}s in the future; max allowed skew is {max_future_skew_seconds}s",
        )
    if age > max_age_seconds:
        return (
            False,
            "stale_timestamp",
            f"Timestamp age {age}s exceeds max allowed {max_age_seconds}s",
        )

    expected = compute_webhook_signature(
        secret, delivery.timestamp_unix, delivery.raw_body, delivery.principal
    )
    if not hmac.compare_digest(expected, delivery.signature_hex.strip().lower()):
        return False, "invalid_signature", "HMAC-SHA256 signed-envelope mismatch"

    return True, "ok", "verified"


def map_sso_to_rbac_scopes(principal: SsoPrincipal) -> set[RbacScope]:
    """Resolve internal RBAC scopes from external SSO/IdP groups."""
    scopes: set[RbacScope] = set()
    for group in principal.groups:
        scopes.update(GROUP_TO_SCOPES.get(group, set()))
    return scopes


def _reject_non_finite_json_constant(value: str) -> None:
    """Reject NaN and Infinity tokens accepted by Python's permissive JSON parser."""
    raise ValueError(f"Non-standard JSON numeric constant: {value}")


def _parse_finite_json_float(value: str) -> float:
    """Reject exponent overflow (for example, 1e9999) instead of accepting infinity."""
    parsed = float(value)
    if not math.isfinite(parsed):
        raise ValueError(f"Non-finite JSON number: {value}")
    return parsed


def _reject_duplicate_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Reject repeated JSON keys instead of accepting json.loads' last-value-wins behavior."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON object key: {key}")
        result[key] = value
    return result


def _resolve_alias(
    parsed: dict[str, object],
    aliases: tuple[str, ...],
    field_name: str,
) -> object | None:
    """Resolve field-name drift but reject conflicting values instead of silently choosing one."""
    supplied = [(key, parsed[key]) for key in aliases if key in parsed and parsed[key] is not None]
    if not supplied:
        return None
    first_value = supplied[0][1]
    if any(value != first_value for _, value in supplied[1:]):
        names = ", ".join(key for key, _ in supplied)
        raise ValueError(f"Conflicting aliases for {field_name}: {names}")
    return first_value


def normalize_shipment_payload(
    raw_body: str,
    tenant_id: str,
) -> NormalizedShipmentEvent:
    """Parse JSON and normalize aliases, rejecting conflicting representations."""
    try:
        parsed = json.loads(
            raw_body,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_non_finite_json_constant,
            parse_float=_parse_finite_json_float,
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON payload: {exc.msg}") from exc
    except RecursionError as exc:
        # Deeply nested input must be quarantined, not allowed to abort the batch.
        raise ValueError("JSON payload exceeds supported nesting depth") from exc

    if not isinstance(parsed, dict):
        raise ValueError("Webhook payload JSON must be an object")

    event_id = _resolve_alias(parsed, ("event_id", "eventId", "id"), "event_id")
    shipment_id = _resolve_alias(
        parsed, ("shipment_id", "shipmentId", "tracking_number"), "shipment_id"
    )
    hold_code = _resolve_alias(
        parsed, ("hold_code", "holdCode", "exception_code"), "hold_code"
    )
    raw_severity_value = _resolve_alias(parsed, ("severity", "priority"), "severity")
    raw_severity = str(raw_severity_value or "").strip().lower()
    normalized_severity = SEVERITY_ALIASES.get(raw_severity)
    source_system_value = _resolve_alias(parsed, ("source_system", "source"), "source_system")
    source_system = source_system_value if source_system_value is not None else "warehouse-webhook"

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
    seen_event_keys: set[tuple[str, str]] | None = None,
    max_age_seconds: int = 300,
    max_future_skew_seconds: int = 30,
) -> ConnectorSyncResult:
    """Authenticate, authorize, deduplicate, and normalize a batch of webhook deliveries.

    seen_event_keys is a teaching in-memory store; production must use an atomic,
    shared durable store keyed by (tenant_id, event_id).
    """
    # Validate configuration before iterating so empty batches cannot bypass checks.
    if not signing_secret.strip():
        raise ValueError("signing_secret must not be blank")
    if isinstance(max_age_seconds, bool) or not isinstance(max_age_seconds, int) or max_age_seconds < 1:
        raise ValueError("max_age_seconds must be a positive integer")
    if (
        isinstance(max_future_skew_seconds, bool)
        or not isinstance(max_future_skew_seconds, int)
        or max_future_skew_seconds < 0
    ):
        raise ValueError("max_future_skew_seconds must be a non-negative integer")
    if isinstance(now_unix, bool) or not isinstance(now_unix, int) or now_unix < 0:
        raise ValueError("now_unix must be a non-negative integer")

    processed_keys = seen_event_keys if seen_event_keys is not None else set()
    processed_events: list[NormalizedShipmentEvent] = []
    duplicate_event_keys: list[tuple[str, str]] = []
    dead_letters: list[DeadLetterRecord] = []

    for delivery in deliveries:
        sig_ok, category, detail = verify_webhook_signature(
            delivery,
            secret=signing_secret,
            now_unix=now_unix,
            max_age_seconds=max_age_seconds,
            max_future_skew_seconds=max_future_skew_seconds,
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

        event_key = (normalized.tenant_id, normalized.event_id)
        if event_key in processed_keys:
            duplicate_event_keys.append(event_key)
            continue

        processed_keys.add(event_key)
        processed_events.append(normalized)

    return ConnectorSyncResult(
        processed_events=processed_events,
        duplicate_event_keys=duplicate_event_keys,
        dead_letters=dead_letters,
        total_deliveries=len(deliveries),
    )
