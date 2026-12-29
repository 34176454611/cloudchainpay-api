import base64

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from sqlalchemy import text

from app.api.deps import get_db
from app.db.session import SessionLocal
from app.main import app
from app.models.api_key import ApiKey
from app.services.api_keys import hash_api_key

client = TestClient(app)


def _clear_database():
    with SessionLocal() as db:
        db.execute(text(
            "TRUNCATE TABLE receipts, payment_intents, merchant_api_keys, merchants CASCADE"
        ))
        db.commit()


def test_merchant_registration_api_key_hash_scope_and_revocation():
    _clear_database()
    public_key = Ed25519PrivateKey.generate().public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    response = client.post(
        "/api/v1/merchants",
        json={
            "display_name": "Integration Merchant",
            "domain": "integration.example.com",
            "signing_key_id": "primary",
            "signing_public_key": base64.b64encode(public_key).decode("ascii"),
        },
    )
    assert response.status_code == 201
    created = response.json()
    raw_key = created["api_key"]
    assert created["identity_status"] == "UNVERIFIED"

    with SessionLocal() as db:
        record = db.query(ApiKey).filter_by(merchant_pk=created["merchant_pk"]).one()
        assert record.key_hash == hash_api_key(raw_key)
        assert raw_key not in record.key_hash

    auth = {"Authorization": f"Bearer {raw_key}"}
    merchant = client.get(
        f"/api/v1/merchants/{created['merchant_id']}",
        headers=auth,
    )
    assert merchant.status_code == 200
    assert merchant.json()["merchant_id"] == created["merchant_id"]

    new_key = client.post(
        "/api/v1/merchants/me/api-keys",
        headers=auth,
        json={"scopes": ["merchant:read"]},
    )
    assert new_key.status_code == 201
    limited_auth = {"Authorization": f"Bearer {new_key.json()['api_key']}"}
    forbidden = client.get("/api/v1/merchants/me/api-keys", headers=limited_auth)
    assert forbidden.status_code == 403
    assert forbidden.json()["error"]["code"] == "INSUFFICIENT_API_KEY_SCOPE"

    revoked = client.delete(
        f"/api/v1/merchants/me/api-keys/{new_key.json()['api_key_id']}",
        headers=auth,
    )
    assert revoked.status_code == 204
    after_revoke = client.get(
        f"/api/v1/merchants/{created['merchant_id']}",
        headers=limited_auth,
    )
    assert after_revoke.status_code == 401
    _clear_database()
