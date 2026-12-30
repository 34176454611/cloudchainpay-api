# CloudChainPay API

CloudChainPay API is the Python MVP service for merchant authentication, signed payment intents, chain observations, portable receipts, and receipt verification.

## Stack

- Python 3.12, FastAPI, Pydantic v2
- PostgreSQL 16, SQLAlchemy 2, Alembic
- RFC 8785 JCS and Ed25519
- Ethereum JSON-RPC and TRON FullNode/SolidityNode read-only adapters
- Docker Compose and GitHub Actions CI

## Local run

1. Copy .env.example to .env.
2. Set a unique local POSTGRES_PASSWORD.
3. Configure two RPC endpoints per chain before testing chain observations. Keep endpoint URLs and credentials out of source control.
4. Start the stack with docker compose up --build. The API container applies Alembic migrations before starting Uvicorn.
5. Open http://localhost:8000/docs.

## Development checks

- python -m pip install -e ".[dev]"
- ruff check app tests
- alembic upgrade head
- pytest

## API surface

- GET /health, GET /ready
- POST /api/v1/merchants, GET /api/v1/merchants/{merchant_id}
- POST /api/v1/merchants/identity/verify
- POST /api/v1/merchants/me/identity-challenges, POST /api/v1/merchants/me/identity-challenges/{challenge_id}/verify
- POST /api/v1/merchants/me/status
- POST /api/v1/merchants/me/api-keys, GET /api/v1/merchants/me/api-keys, DELETE /api/v1/merchants/me/api-keys/{api_key_id}
- POST /api/v1/payments/intents, GET /api/v1/payments/{payment_id}, GET /api/v1/payments/{payment_id}/status
- POST /api/v1/payments/{payment_id}/verify, GET /api/v1/payments/{payment_id}/verifications
- POST /api/v1/receipts/payments/{payment_id}, GET /api/v1/receipts/{receipt_id}, POST /api/v1/receipts/verify
- GET /api/v1/public/stats (aggregate public metrics; no merchant or payment identifiers)

See docs/MERCHANT-INTEGRATION.md for request formats and examples, docs/DEPLOYMENT.md for deployment requirements, and docs/MVP-IMPLEMENTATION-STATUS.md for implementation boundaries. Receipt issuance requires a persistent Receipt Issuer key supplied through environment configuration.

## Verification safety boundary

The repository vendors the protocol repository's Ethereum Mainnet, TRON Mainnet, Ethereum USDT, and TRON USDT candidate profile documents. They are explicitly marked candidate. The API validates exact profile identifiers, versions, chain bindings, asset identifiers, decimals, and domain-separated content hashes. It returns INDETERMINATE for production payment verification while a required profile is not frozen.

The RPC adapters are read-only and require two configured endpoints. Even matching responses are not promoted to VERIFIED while source independence and finality policies remain unresolved. Paired DNS/HTTPS domain control can be recorded as DOMAIN_CONTROL_VERIFIED. Full merchant identity remains unverified until trusted identity-anchor bootstrap and Registry identity binding are independently established. Registry claims are not represented as deployed.

The rate limiter is process-local. Production deployments with multiple API workers must enforce shared rate limiting at the gateway or add a shared coordination backend.

## Branch policy

Active development is on develop. main remains the production baseline and is not modified by this implementation workflow.


Merchant onboarding requires the paired DNS TXT and HTTPS domain-control challenge described in [the Merchant Integration Guide](docs/MERCHANT-INTEGRATION.md). Domain control alone does not activate a merchant; full identity activation remains gated on Registry identity binding.


## Public analytics endpoint

`GET /api/v1/public/stats` returns aggregate counts for verified merchants, payment intents, verification attempts, and issued receipts. It does not return merchant identifiers, payment identifiers, transaction hashes, amounts, or receipt contents. The endpoint is intended for the public CloudChainPay website and should be polled conservatively. Counts are database totals, not a claim of independently verified network-wide activity; verification semantics remain subject to the production gates documented above.
