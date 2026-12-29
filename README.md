# CloudChainPay API

CloudChainPay API is the Python MVP service for merchant payment intents, blockchain payment verification, portable receipts, and third-party receipt verification.

## MVP delivery scope

- FastAPI on Python 3.12+
- PostgreSQL, SQLAlchemy 2, and Alembic
- Ethereum Mainnet and TRON Mainnet payment verification
- Merchant authentication and API key lifecycle
- Payment Intent lifecycle and idempotency
- Portable payment receipts and structured verification reports
- Docker Compose, automated tests, and OpenAPI documentation

The implementation must distinguish RPC availability, transaction execution success, block inclusion, confirmation thresholds, and protocol finality. Missing or insufficient evidence must never be promoted to `VERIFIED`.

Protocol repositories are compatibility references only during MVP delivery. This repository owns the API service implementation.

## Development

Active implementation branch: `develop` (to be created after repository initialization).
