from fastapi.testclient import TestClient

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
