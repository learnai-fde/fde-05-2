"""FDE Module 05.2: Enterprise Integrations, Webhooks, Auth & Data."""

from fde_05_2.connector import (
    compute_webhook_signature,
    map_sso_to_rbac_scopes,
    normalize_shipment_payload,
    process_webhook_batch,
    verify_webhook_signature,
)
from fde_05_2.schemas import (
    ConnectorSyncResult,
    DeadLetterRecord,
    FailureCategory,
    NormalizedShipmentEvent,
    RbacScope,
    SeverityLevel,
    SsoPrincipal,
    WebhookDelivery,
)

__all__ = [
    "ConnectorSyncResult",
    "DeadLetterRecord",
    "FailureCategory",
    "NormalizedShipmentEvent",
    "RbacScope",
    "SeverityLevel",
    "SsoPrincipal",
    "WebhookDelivery",
    "compute_webhook_signature",
    "map_sso_to_rbac_scopes",
    "normalize_shipment_payload",
    "process_webhook_batch",
    "verify_webhook_signature",
]
