from unittest.mock import Mock

from fastapi.testclient import TestClient

from app.db.session import get_db
from app.main import app

client = TestClient(app)


def test_health_returns_ok():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_request_id_is_returned():
    response = client.get("/health", headers={"X-Request-ID": "test-trace-123"})
    assert response.headers["X-Request-ID"] == "test-trace-123"


def test_openapi_is_available():
    response = client.get("/openapi.json")
    assert response.status_code == 200
    assert response.json()["info"]["version"] == "0.1.0"
    schema = response.json()
    assert "requestBody" in schema["paths"]["/api/v1/payments/intents"]["post"]
    assert "requestBody" in schema["paths"]["/api/v1/receipts/verify"]["post"]


def test_process_local_rate_limit_returns_structured_429():
    from app.main import _rate_events, settings

    original_limit = settings.rate_limit_per_minute
    _rate_events.clear()
    settings.rate_limit_per_minute = 2
    try:
        first = client.post("/api/v1/receipts/verify")
        second = client.post("/api/v1/receipts/verify")
        third = client.post("/api/v1/receipts/verify")
        assert first.status_code == 422
        assert second.status_code == 422
        assert third.status_code == 429
        assert third.json()["error"]["code"] == "RATE_LIMIT_EXCEEDED"
        assert third.headers["Retry-After"] == "60"
        assert third.headers["X-Request-ID"]
    finally:
        settings.rate_limit_per_minute = original_limit
        _rate_events.clear()


def test_receipt_verification_body_limit():
    response = client.post(
        "/api/v1/receipts/verify",
        content=b" " * (2 * 1024 * 1024 + 1),
        headers={"Content-Type": "application/json"},
    )
    assert response.status_code == 413
    assert response.json()["error"]["code"] == "RECEIPT_TOO_LARGE"


def test_public_stats_returns_aggregate_counts_only():
    db = Mock()
    db.scalar.side_effect = [2, 17, 23, 11]
    previous_override = app.dependency_overrides.get(get_db)
    app.dependency_overrides[get_db] = lambda: db
    try:
        response = client.get("/api/v1/public/stats")
        assert response.status_code == 200
        payload = response.json()
        assert payload["schema_version"] == "1"
        assert payload["metrics"] == {
            "verified_merchants": 2,
            "payment_intents": 17,
            "verification_attempts": 23,
            "receipts": 11,
        }
        assert payload["privacy"] == "aggregate_counts_only"
        assert payload["generated_at"].endswith("Z")
        assert "payment_id" not in payload
        assert "merchant_id" not in payload
        assert db.scalar.call_count == 4
    finally:
        if previous_override is None:
            app.dependency_overrides.pop(get_db, None)
        else:
            app.dependency_overrides[get_db] = previous_override


def test_public_analytics_cors_allows_official_website_origin():
    response = client.options(
        "/api/v1/public/stats",
        headers={
            "Origin": "https://cloudchainpay.com",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "https://cloudchainpay.com"
    assert "GET" in response.headers["access-control-allow-methods"]


def test_public_analytics_cors_rejects_unlisted_origin():
    response = client.options(
        "/api/v1/public/stats",
        headers={
            "Origin": "https://attacker.example",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert "access-control-allow-origin" not in response.headers
