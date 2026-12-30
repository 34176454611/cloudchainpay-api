# Deployment Guide

## Local Docker Compose

1. Copy .env.example to .env.
2. Replace CHANGE_ME_BEFORE_START with a unique password.
3. Configure RPC URLs only through environment variables or a secret manager. Use two endpoints for each chain that will be observed.
4. Run docker compose up --build.
5. Confirm GET /health returns 200 and GET /ready returns 200.
6. Review the generated OpenAPI document at /docs.

The API container applies Alembic migrations before starting Uvicorn. The Compose setup is intended for a single API container. Both published ports bind to loopback by default so PostgreSQL and the API are not exposed directly to the public network. A production ingress should be configured explicitly rather than relying on the development Compose port mapping.

## Production deployment target

The intended API hostname is https://api.cloudchainpay.com. This repository workflow has not configured DNS, a production host, TLS termination, firewall rules, or production secrets. No production deployment has been performed.

A production deployment requires:

- DNS A/AAAA or CNAME records pointing to a controlled ingress/reverse proxy.
- A valid TLS certificate and HTTPS-only ingress.
- A production PostgreSQL service with encrypted transport, backups, access controls, and tested restore procedures.
- DATABASE_URL and POSTGRES_PASSWORD supplied by a secret manager.
- ETHEREUM_RPC_URLS and TRON_RPC_URLS supplied outside source control.
- RECEIPT_ISSUER_ID, RECEIPT_ISSUER_KEY_ID, and RECEIPT_ISSUER_PRIVATE_KEY_HEX supplied by a secret manager. Generate a new 32-byte Ed25519 seed with a secure key-generation process (for example, openssl rand -hex 32), assign a unique key ID, and store it only in the secret manager. Never use the public test-vector seed in production.
- Two configured endpoints per chain. Operator independence must be established, not inferred from different URLs.
- A shared rate limiter at the gateway or a distributed backend before running multiple API workers.
- Centralized logs, metrics, alerting, request tracing, and retention policy.
- A single migration job before scaling API replicas. Do not allow multiple replicas to race Alembic migrations.
- A reviewed rollback procedure and a backup taken before schema upgrades.

## Verification release gates

Do not expose production payment verification as VERIFIED until all of the following are satisfied:

1. Ethereum and TRON Chain Profiles are frozen with independently verified network identity and genesis observations.
2. Ethereum and TRON Asset Profiles are frozen with on-chain decimals and contract identity corroborated by independent sources.
3. Finality rules, reorganization handling, transfer event-index semantics, and evidence thresholds are frozen.
4. RPC source independence and minimum operator counts are implemented and tested.
5. Merchant DNS/HTTPS identity binding is implemented and validated.
6. Receipt evidence packages contain sufficient raw evidence for third-party re-verification.
7. Independent verification tests pass for success, failure, reorganization, conflicting providers, and missing evidence.

Until then, the verification API returns INDETERMINATE for the current candidate profiles. Registry claims remain unavailable unless an actual production Registry deployment is configured and independently verifiable.
