# fde-05-2: Enterprise Integrations, Webhooks, Auth & Data

Reference implementation for **FDE Module 05.2 (Enterprise Integrations, Webhooks, Auth & Data)**.

## What This Covers

- **HMAC-SHA256 webhook verification & replay protection:** Validates signatures in constant time and rejects stale timestamps before parsing payloads.
- **Idempotency & SSO-to-RBAC scope mapping:** Deduplicates redelivered `event_id` keys and resolves internal permissions from enterprise SSO groups.
- **Schema-drift normalization & dead-letter quarantine:** Normalizes drifted CRM/warehouse field aliases into strict Pydantic v2 models and quarantines invalid or transient failures with retry flags.

## Setup & Running Tests

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
cp .env.example .env
python -m pytest -v
