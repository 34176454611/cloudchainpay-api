# MVP Implementation Plan

## Objective

Deliver a runnable, tested, deployable CloudChainPay API service. Prioritize the merchant-to-payment-to-receipt verification flow over protocol repository work. The protocol repository is a compatibility reference only.

## Required MVP capabilities

1. Merchant registration, status, API-key issuance, hashing, scoped authentication, and revocation. API keys authenticate API access; they do not replace merchant identity or merchant authorization signatures. Merchant private keys remain with merchants.
2. Payment Intent create/query with schema validation, signature verification, expiry checks, payment-condition checks, Payment ID validation, idempotency, and duplicate protection.
3. Live Ethereum Mainnet and TRON Mainnet transfer verification with chain-specific adapters and explicit Chain/Asset Profiles.
4. Portable Receipt creation, schema validation, canonicalization, content hashing, signature verification, evidence references, persistence, query, and export.
5. Third-party Receipt/Evidence Package verification with structured VERIFIED, INDETERMINATE, and REJECTED outcomes.
6. Health/readiness endpoints, consistent JSON errors, request trace IDs, rate limiting, OpenAPI, tests, Docker deployment, and merchant integration documentation.

## Initial API surface

- POST /api/v1/merchants
- GET /api/v1/merchants/{merchant_id}
- POST /api/v1/payments/intents
- GET /api/v1/payments/{payment_id}
- POST /api/v1/payments/{payment_id}/verify
- GET /api/v1/payments/{payment_id}/status
- GET /api/v1/receipts/{receipt_id}
- POST /api/v1/receipts/verify
- GET /health
- GET /ready

## Delivery phases

### Phase 0 — Repository and compatibility audit
Completed as the initial project audit. Preserve the audit record; do not expand it into protocol engineering.

### Phase 1 — Project foundation
Create Python 3.12+ FastAPI application, Pydantic v2 settings/contracts, PostgreSQL persistence, SQLAlchemy 2, Alembic, structured logging, request IDs, error envelope, health/readiness, Dockerfile, Compose, pinned dependencies, and CI tests.

### Phase 2 — Merchant and Intent
Implement merchant lifecycle, API-key hashing/rotation/revocation, authentication dependencies, Intent persistence, idempotency, strict validation, merchant signature verification, and expiration checks.

### Phase 3 — Blockchain verification
Implement separate Ethereum and TRON adapters. Resolve exact chain and asset configuration from explicit profiles. Verify transaction existence, execution result, exact transfer event, recipient, asset, raw amount, duplicate use, block inclusion, and chain-specific confirmation/finality. Preserve raw evidence and source metadata. Do not mark VERIFIED when profile or finality requirements are unresolved.

### Phase 4 — Receipt
Implement portable Receipt schema, canonicalization, content hash, issuer-signature checks, evidence manifest/references, durable storage, retrieval, and export.

### Phase 5 — Verification API
Implement third-party Receipt/Evidence Package verification and deterministic outcome precedence. VERIFIED requires every mandatory predicate; missing/unavailable evidence yields INDETERMINATE; deterministic invalidity/conflict yields REJECTED.

### Phase 6 — Testing and deployment
Add unit, integration, API, database, security, and chain-adapter fixture tests; Docker Compose smoke tests; deployment configuration; operational runbook; merchant docs; and production readiness checks.

## Technology

- Python 3.12+
- FastAPI and Pydantic v2
- PostgreSQL, SQLAlchemy 2, Alembic
- Pytest
- Docker and Docker Compose
- Redis only if a demonstrated asynchronous job/coordination/cache requirement makes it necessary.

Keep API and data contracts portable for a later Java implementation. Do not add infrastructure without an MVP requirement.

## Initial database entities

- merchants: merchant identity reference, status, timestamps, metadata.
- api_keys: key prefix, cryptographic hash, scopes, status, expiry/revocation timestamps; never store plaintext keys.
- payment_intents: Payment ID, merchant ID, merchant order reference, canonical intent payload, intent hash, signature envelope, chain/asset references, amount, recipient, expiry, state.
- payment_verification_attempts: intent reference, idempotency key, outcome, reason codes, timestamps.
- chain_observations: chain/profile, transaction and block identifiers, provider/source identity, raw evidence hash/reference, observed state.
- transfer_claims: canonical chain + transaction + event locator, associated Payment ID, uniqueness constraints to prevent reuse.
- receipts: Receipt ID, Payment ID, schema version, canonical payload, content hash, issuer signature, evidence manifest reference, timestamps.
- receipt_evidence: receipt reference, evidence type, content hash, storage reference, source metadata.
- request_idempotency: scoped key, request hash, response reference/status, expiry.
- audit_events: security-relevant merchant/key/intent/verification lifecycle events.

Use database constraints and transactions for uniqueness and idempotency. Keep chain-specific raw fields in typed adapter evidence or versioned JSONB; do not flatten different chain semantics into ambiguous fields.

## Release gates

- All required automated tests pass; no existing test is removed to make the suite pass.
- No fake chain evidence or mocked success is used as production verification.
- Ethereum and TRON adapters have separate chain-specific tests and documented limitations.
- API keys are hashed, secrets are not logged, and merchant signing private keys are never collected.
- Receipt integrity and verification outcomes are deterministic and fail closed.
- Docker deployment and health/readiness checks work.
- DNS, TLS, hosting, secrets, monitoring, and production credentials are verified before declaring production deployment.
