# CloudChainPay API MVP Architecture

## Architecture decision

The first delivery is a Python 3.12+ modular monolith. It provides a real API and payment-evidence workflow without requiring protocol Registry deployment or premature distributed infrastructure. PostgreSQL is the system of record. Redis is excluded until an actual asynchronous workload requires it.

## Logical components

- API layer: FastAPI routers, request/response schemas, authentication, rate limiting, request trace IDs, and uniform error handling.
- Merchant module: merchant records, API-key lifecycle, scopes, and authorization boundaries.
- Intent module: Payment Intent validation, canonical payload handling, signature verification, expiry, idempotency, and state transitions.
- Chain profiles: explicit network and asset configuration. Ethereum Mainnet and TRON Mainnet are separate profiles; EVM adapter design remains extensible to BNB Smart Chain.
- Blockchain adapters: chain-specific RPC clients, transaction/receipt retrieval, transfer decoding, block inclusion and finality assessment, provider/source metadata, and raw evidence capture.
- Verification engine: deterministic predicates and outcome precedence. It never upgrades unknown or missing evidence to success.
- Receipt module: portable Receipt schema, canonicalization, hashing, issuer signature, evidence manifest, persistence, and export.
- Persistence layer: SQLAlchemy 2 models and repositories, Alembic migrations, PostgreSQL constraints and transactions.
- Operations: structured logs, metrics hooks, health/readiness, Docker, CI, and deployment runbook.
- Registry boundary: reserved adapter/interface only. No fake contract address, claim, or on-chain Registry proof.

## Verification pipeline

1. Authenticate the API caller and authorize merchant/payment access.
2. Load and validate the Payment Intent and signature envelope.
3. Resolve exact Chain Profile and Asset Profile; reject unsupported or ambiguous profile references.
4. Query the selected chain using its own adapter.
5. Bind transaction identity to the requested chain and retrieve execution and inclusion evidence.
6. Decode exact transfer candidates and match chain, asset contract, recipient, raw integer amount, and event locator.
7. Check duplicate transfer use transactionally.
8. Evaluate confirmations/finality using the chain-specific policy and evidence assurance actually available.
9. Produce a structured report with predicate-level results and evidence references.
10. Generate a Receipt only when applicable issuance predicates are satisfied.

## State and result semantics

Keep operational states distinct from verification outcomes. An RPC timeout is not proof that a payment failed.

- VERIFIED: all mandatory predicates are positively established.
- INDETERMINATE: evidence is missing, unavailable, unresolved, insufficiently corroborated, or finality cannot be established.
- REJECTED: deterministic invalid signature, malformed binding, wrong chain/asset/recipient/amount, replay, or other conclusive protocol failure.

Do not return VERIFIED based only on a successful RPC response or transaction status.

## Persistence model

See MVP-IMPLEMENTATION-PLAN.md for the initial entity inventory. Use opaque internal IDs, exact protocol identifiers for external fields, integer/decimal-string monetary values, UTC timestamps, unique constraints on API-key hashes and transfer locators, and append-only audit/evidence records where practical.

## API contracts

Version all public routes under /api/v1. Keep request and response schemas explicit and stable. Use idempotency keys on create/verify operations. Include request trace ID in response metadata and error bodies. Publish OpenAPI from FastAPI and maintain example requests/responses.

## Java migration compatibility

Keep domain rules independent of FastAPI and SQLAlchemy. Define explicit service interfaces, repository interfaces, chain-adapter contracts, canonical JSON/hash functions, and versioned DTOs. A later Java service should reproduce the same API contract, database semantics, verification predicates, and Receipt bytes without changing protocol semantics.
