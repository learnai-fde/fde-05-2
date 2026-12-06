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
    sig = (
        "0" * 64
        if bad_signature
        else compute_webhook_signature(TEST_SECRET, timestamp_unix, raw)
    )
    return WebhookDelivery(
        delivery_id=delivery_id,
        timestamp_unix=timestamp_unix,
        signature_hex=sig,
        raw_body=raw,
        principal=SsoPrincipal(
            subject="svc-warehouse@northwind.example",
            tenant_id="tenant-northwind",
            groups=groups if groups is not None else ["nw-warehouse-service"],
        ),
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
    assert result.duplicate_event_ids == ["evt-1001"]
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
