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

## Local development

1. Copy `.env.example` to `.env` and set a non-default database password.
2. Start the API and PostgreSQL:

   ```bash
   docker compose up --build
   ```

3. Open the OpenAPI page at `http://localhost:8000/docs`.
4. Run tests locally:

   ```bash
   python -m pip install -e ".[dev]"
   pytest
   ruff check app tests
   ```

The current foundation exposes `GET /health` and `GET /ready`. Business endpoints are added in the subsequent MVP phases.

Active implementation branch: `develop`.
