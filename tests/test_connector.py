"""Tests for webhook HMAC verification, deduplication, SSO/RBAC mapping, and schema drift."""

from __future__ import annotations

import json
import pytest
from pydantic import ValidationError

from fde_05_2.connector import (
    compute_webhook_signature,
    map_sso_to_rbac_scopes,
    process_webhook_batch,
)
from fde_05_2.schemas import SsoPrincipal, WebhookDelivery

TEST_SECRET = "northwind-local-signing-secret"
NOW_UNIX = 1_780_000_000


def _make_delivery(
    delivery_id: str,
    payload: dict[str, object] | str,
    groups: list[str] | None = None,
    timestamp_unix: int = NOW_UNIX,
    bad_signature: bool = False,
    simulated_transient_failure: bool = False,
) -> WebhookDelivery:
    raw = payload if isinstance(payload, str) else json.dumps(payload)
    principal = SsoPrincipal(
        subject="svc-warehouse@northwind.example",
        tenant_id="tenant-northwind",
        groups=groups if groups is not None else ["nw-warehouse-service"],
    )
    sig = (
        "0" * 64
        if bad_signature
        else compute_webhook_signature(TEST_SECRET, timestamp_unix, raw, principal)
    )
    return WebhookDelivery(
        delivery_id=delivery_id,
        timestamp_unix=timestamp_unix,
        signature_hex=sig,
        raw_body=raw,
        principal=principal,
        simulated_transient_failure=simulated_transient_failure,
    )


def test_normalizes_drifted_payload_and_deduplicates_redelivery() -> None:
    drifted_payload = {
        "eventId": "evt-1001",
        "shipmentId": "SHP-88421",
        "holdCode": "CUSTOMS_DOC_MISSING",
        "priority": "urgent",
        "source": "legacy-wms-eu",
    }
    d1 = _make_delivery("del-1", drifted_payload)
    d2 = _make_delivery("del-2", drifted_payload)

    result = process_webhook_batch([d1, d2], TEST_SECRET, now_unix=NOW_UNIX)
    assert result.total_deliveries == 2
    assert len(result.processed_events) == 1
    assert result.processed_events[0].event_id == "evt-1001"
    assert result.processed_events[0].shipment_id == "SHP-88421"
    assert result.processed_events[0].severity == "high"
    assert result.duplicate_event_keys == [("tenant-northwind", "evt-1001")]
    assert result.dead_letters == []


def test_quarantines_invalid_signature_and_stale_timestamp() -> None:
    payload = {"event_id": "evt-2", "shipment_id": "SHP-2", "hold_code": "H1", "severity": "low"}
    bad_sig = _make_delivery("del-bad-sig", payload, bad_signature=True)
    stale = _make_delivery("del-stale", payload, timestamp_unix=NOW_UNIX - 900)

    result = process_webhook_batch([bad_sig, stale], TEST_SECRET, now_unix=NOW_UNIX)
    assert result.processed_events == []
    categories = {item.delivery_id: item.category for item in result.dead_letters}
    assert categories["del-bad-sig"] == "invalid_signature"
    assert categories["del-stale"] == "stale_timestamp"
    assert all(not item.retryable for item in result.dead_letters)


def test_enforces_sso_to_rbac_scope_mapping() -> None:
    payload = {"event_id": "evt-3", "shipment_id": "SHP-3", "hold_code": "H2", "severity": "medium"}
    readonly_delivery = _make_delivery("del-ro", payload, groups=["nw-readonly-audit"])

    scopes = map_sso_to_rbac_scopes(readonly_delivery.principal)
    assert scopes == {"shipments:read"}

    result = process_webhook_batch([readonly_delivery], TEST_SECRET, now_unix=NOW_UNIX)
    assert result.processed_events == []
    assert len(result.dead_letters) == 1
    assert result.dead_letters[0].category == "unauthorized_role"


def test_quarantines_malformed_payload_and_marks_transient_error_retryable() -> None:
    malformed = _make_delivery("del-bad-json", "{broken-json")
    transient = _make_delivery(
        "del-temp",
        {"event_id": "evt-4", "shipment_id": "SHP-4", "hold_code": "H3", "severity": "low"},
        simulated_transient_failure=True,
    )

    result = process_webhook_batch([malformed, transient], TEST_SECRET, now_unix=NOW_UNIX)
    by_id = {item.delivery_id: item for item in result.dead_letters}
    assert by_id["del-bad-json"].category == "malformed_payload"
    assert by_id["del-bad-json"].retryable is False
    assert by_id["del-temp"].category == "transient_upstream_error"
    assert by_id["del-temp"].retryable is True


def test_rejects_boolean_timestamp() -> None:
    with pytest.raises(ValidationError):
        WebhookDelivery(
            delivery_id="bad",
            timestamp_unix=True,  # type: ignore[arg-type]
            signature_hex="abc",
            raw_body="{}",
            principal=SsoPrincipal(subject="u", tenant_id="t"),
        )


def test_signature_binds_principal_identity_and_groups() -> None:
    delivery = _make_delivery(
        "del-identity",
        {"event_id": "evt-identity", "shipment_id": "SHP-I", "hold_code": "H1", "severity": "low"},
    )
    tampered = delivery.model_copy(
        update={
            "principal": SsoPrincipal(
                subject="attacker",
                tenant_id="tenant-other",
                groups=["nw-warehouse-service"],
            )
        }
    )
    result = process_webhook_batch([tampered], TEST_SECRET, now_unix=NOW_UNIX)
    assert result.processed_events == []
    assert result.dead_letters[0].category == "invalid_signature"


def test_idempotency_is_scoped_to_tenant() -> None:
    payload = {"event_id": "evt-shared", "shipment_id": "SHP-1", "hold_code": "H1", "severity": "low"}
    first = _make_delivery("del-tenant-a", payload)
    other_principal = SsoPrincipal(
        subject="svc-warehouse@other.example",
        tenant_id="tenant-other",
        groups=["nw-warehouse-service"],
    )
    other_signature = compute_webhook_signature(TEST_SECRET, NOW_UNIX, first.raw_body, other_principal)
    second = first.model_copy(
        update={
            "delivery_id": "del-tenant-b",
            "principal": other_principal,
            "signature_hex": other_signature,
        }
    )
    result = process_webhook_batch([first, second], TEST_SECRET, now_unix=NOW_UNIX)
    assert len(result.processed_events) == 2
    assert {event.tenant_id for event in result.processed_events} == {"tenant-northwind", "tenant-other"}
    assert result.duplicate_event_keys == []


def test_rejects_timestamp_beyond_future_skew() -> None:
    future = _make_delivery(
        "del-future",
        {"event_id": "evt-future", "shipment_id": "SHP-F", "hold_code": "H1", "severity": "low"},
        timestamp_unix=NOW_UNIX + 31,
    )
    result = process_webhook_batch([future], TEST_SECRET, now_unix=NOW_UNIX)
    assert result.processed_events == []
    assert result.dead_letters[0].category == "future_timestamp"


def test_accepts_timestamp_within_configured_future_skew() -> None:
    future = _make_delivery(
        "del-small-skew",
        {"event_id": "evt-skew", "shipment_id": "SHP-S", "hold_code": "H1", "severity": "low"},
        timestamp_unix=NOW_UNIX + 30,
    )
    result = process_webhook_batch([future], TEST_SECRET, now_unix=NOW_UNIX)
    assert len(result.processed_events) == 1


def test_idempotency_store_uses_tenant_event_tuples() -&gt; None:
    payload = {"event_id": "evt-persist", "shipment_id": "SHP-P", "hold_code": "H1", "severity": "low"}
    delivery = _make_delivery("del-persist", payload)
    seen: set[tuple[str, str]] = set()
    first = process_webhook_batch([delivery], TEST_SECRET, now_unix=NOW_UNIX, seen_event_keys=seen)
    second = process_webhook_batch([delivery], TEST_SECRET, now_unix=NOW_UNIX, seen_event_keys=seen)
    assert len(first.processed_events) == 1
    assert second.duplicate_event_keys == [("tenant-northwind", "evt-persist")]


def test_rejects_conflicting_identifier_aliases() -&gt; None:
    conflicting = _make_delivery(
        "del-conflict",
        {
            "event_id": "evt-canonical",
            "eventId": "evt-different",
            "shipment_id": "SHP-C",
            "hold_code": "H1",
            "severity": "low",
        },
    )
    result = process_webhook_batch([conflicting], TEST_SECRET, now_unix=NOW_UNIX)
    assert result.processed_events == []
    assert result.dead_letters[0].category == "malformed_payload"
    assert "Conflicting aliases for event_id" in result.dead_letters[0].detail


def test_quarantines_duplicate_json_object_keys() -&gt; None:
    duplicate_key_body = (
        '{"event_id":"evt-first","event_id":"evt-second",'
        '"shipment_id":"SHP-D","hold_code":"H1","severity":"low"}'
    )
    delivery = _make_delivery("del-duplicate-json-key", duplicate_key_body)
    result = process_webhook_batch([delivery], TEST_SECRET, now_unix=NOW_UNIX)
    assert result.processed_events == []
    assert result.dead_letters[0].category == "malformed_payload"
    assert "Duplicate JSON object key: event_id" in result.dead_letters[0].detail


def test_rejects_boolean_or_float_replay_window_configuration() -&gt; None:
    delivery = _make_delivery(
        "del-config",
        {"event_id": "evt-config", "shipment_id": "SHP-CFG", "hold_code": "H1", "severity": "low"},
    )
    with pytest.raises(ValueError, match="max_age_seconds must be a positive integer"):
        process_webhook_batch([delivery], TEST_SECRET, now_unix=NOW_UNIX, max_age_seconds=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="max_future_skew_seconds must be a non-negative integer"):
        process_webhook_batch([delivery], TEST_SECRET, now_unix=NOW_UNIX, max_future_skew_seconds=1.5)  # type: ignore[arg-type]


def test_quarantines_non_standard_json_numeric_constants() -&gt; None:
    body = (
        '{"event_id":"evt-nan","shipment_id":"SHP-N",'
        '"hold_code":"H1","severity":"low","unexpected":NaN}'
    )
    delivery = _make_delivery("del-nan", body)
    result = process_webhook_batch([delivery], TEST_SECRET, now_unix=NOW_UNIX)
    assert result.processed_events == []
    assert result.dead_letters[0].category == "malformed_payload"
    assert "Non-standard JSON numeric constant: NaN" in result.dead_letters[0].detail


def test_validates_configuration_for_empty_batches() -&gt; None:
    with pytest.raises(ValueError, match="signing_secret must not be blank"):
        process_webhook_batch([], "   ", now_unix=NOW_UNIX)
    with pytest.raises(ValueError, match="now_unix must be a non-negative integer"):
        process_webhook_batch([], TEST_SECRET, now_unix=True)  # type: ignore[arg-type]


def test_signature_covers_structured_envelope_with_delimiter_like_body_content() -&gt; None:
    principal = SsoPrincipal(
        subject="svc-warehouse@northwind.example",
        tenant_id="tenant-northwind",
        groups=["nw-warehouse-service"],
    )
    body = json.dumps({
        "event_id": "evt-structured-signature",
        "shipment_id": "SHP-STRUCT",
        "hold_code": "H1",
        "severity": "low",
        "note": "value.with.delimiters.{x:1}",
    })
    signature = compute_webhook_signature(TEST_SECRET, NOW_UNIX, body, principal)
    delivery = WebhookDelivery(
        delivery_id="del-structured-signature",
        timestamp_unix=NOW_UNIX,
        signature_hex=signature,
        raw_body=body,
        principal=principal,
    )
    result = process_webhook_batch([delivery], TEST_SECRET, now_unix=NOW_UNIX)
    assert len(result.processed_events) == 1
    assert result.dead_letters == []


def test_signature_helper_rejects_boolean_or_negative_timestamp() -&gt; None:
    principal = SsoPrincipal(subject="svc", tenant_id="tenant")
    with pytest.raises(ValueError, match="timestamp_unix must be a non-negative integer"):
        compute_webhook_signature(TEST_SECRET, True, "{}", principal)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="timestamp_unix must be a non-negative integer"):
        compute_webhook_signature(TEST_SECRET, -1, "{}", principal)


def test_quarantines_excessively_nested_json_without_aborting_batch() -&gt; None:
    deeply_nested_body = "[" * 12_000 + "0" + "]" * 12_000
    delivery = _make_delivery("del-deep-json", deeply_nested_body)

    result = process_webhook_batch([delivery], TEST_SECRET, now_unix=NOW_UNIX)

    assert result.processed_events == []
    assert len(result.dead_letters) == 1
    assert result.dead_letters[0].category == "malformed_payload"
    assert result.dead_letters[0].retryable is False
    assert result.dead_letters[0].detail == "JSON payload exceeds supported nesting depth"


def test_signature_binds_exact_raw_body_text_including_whitespace() -&gt; None:
    payload = '{"event_id":"evt-raw-body","shipment_id":"SHP-R", "hold_code":"H1","severity":"low"}'
    delivery = _make_delivery("del-raw-body", payload)
    altered = delivery.model_copy(update={"raw_body": payload.replace(", ", ",")})

    result = process_webhook_batch([altered], TEST_SECRET, now_unix=NOW_UNIX)

    assert result.processed_events == []
    assert len(result.dead_letters) == 1
    assert result.dead_letters[0].category == "invalid_signature"


def test_quarantines_overflowing_json_exponent() -&gt; None:
    body = (
        '{"event_id":"evt-overflow","shipment_id":"SHP-O",'
        '"hold_code":"H1","severity":"low","unexpected":1e9999}'
    )
    delivery = _make_delivery("del-overflow", body)
    result = process_webhook_batch([delivery], TEST_SECRET, now_unix=NOW_UNIX)

    assert result.processed_events == []
    assert len(result.dead_letters) == 1
    assert result.dead_letters[0].category == "malformed_payload"
    assert result.dead_letters[0].retryable is False
    assert "Non-finite JSON number: 1e9999" in result.dead_letters[0].detail
EOF
