import base64
import uuid
from datetime import datetime, timedelta, timezone

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from sqlalchemy import text

from app.db.session import SessionLocal
from app.main import app
from app.models.api_key import ApiKey
from app.profiles.catalog import load_catalog, profile_content_hash
from app.services.api_keys import hash_api_key
from app.services.payment_intents import (
    compute_intent_hash,
    derive_payment_id,
    derive_recipient_commitment,
)

client = TestClient(app)


def _clear_database():
    with SessionLocal() as db:
        db.execute(text(
            "TRUNCATE TABLE receipts, payment_intents, merchant_api_keys, merchants CASCADE"
        ))
        db.commit()


def test_merchant_payment_intent_verification_receipt_and_key_lifecycle(monkeypatch):
    from app.core.config import get_settings

    settings = get_settings()
    monkeypatch.setattr(settings, "receipt_issuer_id", "cloudchainpay-api-ci")
    monkeypatch.setattr(settings, "receipt_issuer_key_id", "ci-test-issuer-key")
    monkeypatch.setattr(settings, "receipt_issuer_private_key_hex", bytes(range(32)).hex())
    _clear_database()
    try:
        private_key = Ed25519PrivateKey.generate()
        public_key = private_key.public_key().public_bytes(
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
        merchant_id = created["merchant_id"]
        assert created["identity_status"] == "UNVERIFIED"
        assert created["status"] == "PENDING"

        with SessionLocal() as db:
            record = db.query(ApiKey).filter_by(
                merchant_pk=uuid.UUID(created["merchant_pk"])
            ).one()
            assert record.key_hash == hash_api_key(raw_key)
            assert raw_key not in record.key_hash

        auth = {"Authorization": f"Bearer {raw_key}"}
        blocked_activation = client.post(
            "/api/v1/merchants/me/status", headers=auth, json={"status": "ACTIVE"}
        )
        assert blocked_activation.status_code == 409
        assert blocked_activation.json()["error"]["code"] == "MERCHANT_IDENTITY_UNVERIFIED"

        challenge_response = client.post(
            "/api/v1/merchants/me/identity-challenges", headers=auth
        )
        assert challenge_response.status_code == 201
        challenge = challenge_response.json()
        assert challenge["method"] == "DNS_TXT_AND_HTTPS"
        assert challenge["txt_name"] == "_cloudchainpay-challenge.integration.example.com"
        from app.services import merchant_identity
        monkeypatch.setattr(
            merchant_identity, "lookup_txt_records",
            lambda name: [challenge["txt_value"]] if name == challenge["txt_name"] else [],
        )
        async def fake_https(domain, merchant_id, challenge_id, challenge_value, expires_at):
            return challenge_value == challenge["txt_value"]
        from app.api.routes import merchants as merchant_routes
        monkeypatch.setattr(merchant_routes, "verify_https_challenge", fake_https)
        verified = client.post(
            f"/api/v1/merchants/me/identity-challenges/{challenge['challenge_id']}/verify",
            headers=auth,
            json={"challenge_value": challenge["txt_value"]},
        )
        assert verified.status_code == 200
        assert verified.json()["status"] == "VERIFIED"
        assert verified.json()["identity_status"] == "DOMAIN_CONTROL_VERIFIED"
        assert verified.json()["merchant_status"] == "PENDING"

        # A merchant cannot self-activate after domain control verification.
        self_activation = client.post(
            "/api/v1/merchants/me/status",
            headers=auth,
            json={"status": "ACTIVE"},
        )
        assert self_activation.status_code == 409
        assert self_activation.json()["error"]["code"] == "MERCHANT_IDENTITY_UNVERIFIED"

        # The development-only admin endpoint must be unavailable in production.
        settings = get_settings()
        monkeypatch.setattr(settings, "environment", "production")
        monkeypatch.setattr(settings, "admin_api_key", "ci-admin-secret")
        production_review = client.post(
            f"/api/v1/merchants/admin/{merchant_id}/dev-activate",
            headers={"X-Admin-API-Key": "ci-admin-secret"},
        )
        assert production_review.status_code == 404

        # Local development approval is separate from domain control verification.
        settings = get_settings()
        monkeypatch.setattr(settings, "environment", "development")
        monkeypatch.setattr(settings, "admin_api_key", "ci-admin-secret")

        unauthorized_review = client.post(
            f"/api/v1/merchants/admin/{merchant_id}/dev-activate",
            headers={"X-Admin-API-Key": "wrong-secret"},
        )
        assert unauthorized_review.status_code == 401

        approved = client.post(
            f"/api/v1/merchants/admin/{merchant_id}/dev-activate",
            headers={"X-Admin-API-Key": "ci-admin-secret"},
        )
        assert approved.status_code == 200
        assert approved.json()["identity_status"] == "DOMAIN_CONTROL_VERIFIED"
        assert approved.json()["status"] == "ACTIVE"

        # Repeating development activation for an already-active merchant is idempotent.
        approved_again = client.post(
            f"/api/v1/merchants/admin/{merchant_id}/dev-activate",
            headers={"X-Admin-API-Key": "ci-admin-secret"},
        )
        assert approved_again.status_code == 200
        assert approved_again.json()["status"] == "ACTIVE"

        # Development activation must not clear a suspended merchant state.
        from app.models.merchant import Merchant
        with SessionLocal() as db:
            merchant_record = db.query(Merchant).filter_by(
                merchant_id=merchant_id
            ).one()
            merchant_record.status = "SUSPENDED"
            db.commit()
        blocked_admin_reactivation = client.post(
            f"/api/v1/merchants/admin/{merchant_id}/dev-activate",
            headers={"X-Admin-API-Key": "ci-admin-secret"},
        )
        assert blocked_admin_reactivation.status_code == 409
        assert blocked_admin_reactivation.json()["error"]["code"] == "MERCHANT_STATUS_NOT_ACTIVATABLE"
        with SessionLocal() as db:
            merchant_record = db.query(Merchant).filter_by(
                merchant_id=merchant_id
            ).one()
            merchant_record.status = "ACTIVE"
            db.commit()

        activated = client.get(f"/api/v1/merchants/{merchant_id}", headers=auth)
        assert activated.status_code == 200
        assert activated.json()["identity_status"] == "DOMAIN_CONTROL_VERIFIED"

        # Simulate the Registry completing full identity verification.
        from app.models.merchant import Merchant
        with SessionLocal() as db:
            merchant_record = db.query(Merchant).filter_by(
                merchant_id=merchant_id
            ).one()
            merchant_record.identity_status = "VERIFIED"
            db.commit()

        suspended = client.post(
            "/api/v1/merchants/me/status", headers=auth, json={"status": "SUSPENDED"}
        )
        assert suspended.status_code == 200
        blocked_while_suspended = client.get(
            f"/api/v1/merchants/{merchant_id}", headers=auth
        )
        assert blocked_while_suspended.status_code == 403
        reactivated = client.post(
            "/api/v1/merchants/me/status", headers=auth, json={"status": "ACTIVE"}
        )
        assert reactivated.status_code == 409
        assert reactivated.json()["error"]["code"] == "MERCHANT_REACTIVATION_REQUIRES_ADMIN"
        with SessionLocal() as db:
            merchant_record = db.query(Merchant).filter_by(
                merchant_id=merchant_id
            ).one()
            assert merchant_record.status == "SUSPENDED"
            # Simulate a separate trusted administrator action so the remainder
            # of this integration test can exercise active-merchant payment APIs.
            merchant_record.status = "ACTIVE"
            db.commit()

        oversized_intent = client.post(
            "/api/v1/payments/intents",
            headers=auth,
            content=b" " * (64 * 1024 + 1),
        )
        assert oversized_intent.status_code == 413

        merchant = client.get(f"/api/v1/merchants/{merchant_id}", headers=auth)
        assert merchant.status_code == 200

        chain = load_catalog()["eip155.ethereum-mainnet"]
        asset = load_catalog()["asset.usdt.ethereum"]
        nonce = "12" * 16
        order_reference = "integration-order-001"
        recipient = "0x1111111111111111111111111111111111111111"
        now = datetime.now(timezone.utc).replace(microsecond=0)
        intent = {
            "protocol_version": "0.1",
            "merchant_id": merchant_id,
            "payment_id": derive_payment_id(merchant_id, order_reference, bytes.fromhex(nonce)),
            "order_reference": order_reference,
            "order_nonce": nonce,
            "payment_nonce": "34" * 16,
            "payment_options": [{
                "option_id": "ethereum-usdt",
                "chain_ref": chain["chain_ref"],
                "chain_profile_ref": {
                    "profile_id": chain["profile_id"],
                    "profile_version": chain["profile_version"],
                    "profile_hash": profile_content_hash(chain, "chain"),
                },
                "asset_ref": {
                    "profile_id": asset["profile_id"],
                    "profile_version": asset["profile_version"],
                    "profile_hash": profile_content_hash(asset, "asset"),
                    "standard": asset["asset_standard"],
                    "identifier": asset["asset_identifier"],
                    "decimals": asset["decimals"],
                },
                "recipient": recipient,
                "amount_base_units": "2500000",
                "binding_profile": "evm-erc20-transfer-v0.1",
                "finality_profile": "ethereum-mainnet-finalized-v0.1",
                "recipient_commitment": derive_recipient_commitment(chain["chain_ref"], recipient),
            }, {
                "option_id": "tron-usdt",
                "chain_ref": "tron:728126428",
                "chain_profile_ref": {
                    "profile_id": "tron.mainnet",
                    "profile_version": "0.1.0",
                    "profile_hash": profile_content_hash(load_catalog()["tron.mainnet"], "chain"),
                },
                "asset_ref": {
                    "profile_id": "asset.usdt.tron",
                    "profile_version": "0.1.0",
                    "profile_hash": profile_content_hash(load_catalog()["asset.usdt.tron"], "asset"),
                    "standard": "trc20",
                    "identifier": "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
                    "decimals": 6,
                },
                "recipient": "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
                "amount_base_units": "2500000",
                "binding_profile": "tron-trc20-transfer-v0.1",
                "finality_profile": "tron-mainnet-solidified-v0.1",
                "recipient_commitment": derive_recipient_commitment(
                    "tron:728126428", "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb"
                ),
            }],
            "issued_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "expires_at": (now + timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        digest = compute_intent_hash(intent)
        key_id = "primary"
        signing_message = (
            b"CCP-INTENT-SIGN-V1\x00"
            + digest
            + len(key_id).to_bytes(2, "big")
            + key_id.encode("ascii")
        )
        envelope = {
            "intent": intent,
            "signature": {
                "signature_version": "0.1",
                "signature_algorithm": "Ed25519",
                "key_id": key_id,
                "intent_hash": digest.hex(),
                "signature": base64.b64encode(private_key.sign(signing_message)).decode("ascii"),
            },
        }

        created_intent = client.post(
            "/api/v1/payments/intents", headers=auth, json=envelope
        )
        assert created_intent.status_code == 201
        payment_id = created_intent.json()["payment_id"]
        assert payment_id == intent["payment_id"]

        replayed_intent = client.post(
            "/api/v1/payments/intents", headers=auth, json=envelope
        )
        assert replayed_intent.status_code == 200
        assert replayed_intent.json()["payment_id"] == payment_id

        conflicting_intent = {**intent, "order_nonce": "56" * 16, "payment_nonce": "78" * 16}
        conflicting_intent["payment_id"] = derive_payment_id(
            merchant_id, order_reference, bytes.fromhex(conflicting_intent["order_nonce"])
        )
        conflicting_digest = compute_intent_hash(conflicting_intent)
        conflicting_message = (
            b"CCP-INTENT-SIGN-V1\x00"
            + conflicting_digest
            + len(key_id).to_bytes(2, "big")
            + key_id.encode("ascii")
        )
        conflicting_envelope = {
            "intent": conflicting_intent,
            "signature": {
                "signature_version": "0.1",
                "signature_algorithm": "Ed25519",
                "key_id": key_id,
                "intent_hash": conflicting_digest.hex(),
                "signature": base64.b64encode(
                    private_key.sign(conflicting_message)
                ).decode("ascii"),
            },
        }
        order_conflict = client.post(
            "/api/v1/payments/intents", headers=auth, json=conflicting_envelope
        )
        assert order_conflict.status_code == 409
        assert order_conflict.json()["error"]["code"] == "ORDER_REFERENCE_CONFLICT"

        chain_result = client.post(
            f"/api/v1/payments/{payment_id}/verify",
            headers=auth,
            json={
                "option_id": "ethereum-usdt",
                "transaction_id": "0x" + "a" * 64,
                "event_index": 0,
            },
        )
        assert chain_result.status_code == 200
        assert chain_result.json()["status"] == "INDETERMINATE"
        assert chain_result.json()["report"]["reason_code"] == "PROFILE_NOT_FROZEN"

        tron_result = client.post(
            f"/api/v1/payments/{payment_id}/verify",
            headers=auth,
            json={
                "option_id": "tron-usdt",
                "transaction_id": "b" * 64,
                "event_index": 0,
            },
        )
        assert tron_result.status_code == 200
        assert tron_result.json()["status"] == "INDETERMINATE"
        assert tron_result.json()["report"]["reason_code"] == "PROFILE_NOT_FROZEN"

        verification_history = client.get(
            f"/api/v1/payments/{payment_id}/verifications", headers=auth
        )
        assert verification_history.status_code == 200
        assert len(verification_history.json()) == 2
        assert {item["option_id"] for item in verification_history.json()} == {
            "ethereum-usdt", "tron-usdt"
        }

        payment_status = client.get(
            f"/api/v1/payments/{payment_id}/status", headers=auth
        )
        assert payment_status.status_code == 200
        assert payment_status.json()["verification_status"] == "INDETERMINATE"
        assert payment_status.json()["payment_status"] == "UNCONFIRMED"

        receipt_result = client.post(
            f"/api/v1/receipts/payments/{payment_id}",
            headers=auth,
            json={
                "option_id": "ethereum-usdt",
                "transaction_id": "0x" + "b" * 64,
                "event_index": 0,
            },
        )
        assert receipt_result.status_code == 201
        receipt_id = receipt_result.json()["receipt_id"]
        assert receipt_result.json()["verification_status"] == "INDETERMINATE"

        fetched_receipt = client.get(f"/api/v1/receipts/{receipt_id}", headers=auth)
        assert fetched_receipt.status_code == 200
        assert fetched_receipt.json()["receipt_id"] == receipt_id
        assert fetched_receipt.json()["content_hash"]["algorithm"] == "SHA-256"
        assert fetched_receipt.json()["issuer_signature"]["algorithm"] == "Ed25519"
        assert fetched_receipt.json()["settlement"]["transaction_id"] == "0x" + "b" * 64
        assert fetched_receipt.json()["verification"][0]["report"] is None
        assert fetched_receipt.json()["issuer_key_status_evidence"]["authority_status"] == "UNVERIFIED"

        third_party = client.post(
            "/api/v1/receipts/verify",
            json={"receipt": fetched_receipt.json()},
        )
        assert third_party.status_code == 200
        assert third_party.json()["status"] == "INDETERMINATE"
        issuer_check = next(
            check for check in third_party.json()["checks"]
            if check["check"] == "receipt_issuer_signature"
        )
        assert issuer_check["status"] == "PASSED"

        new_key = client.post(
            "/api/v1/merchants/me/api-keys",
            headers=auth,
            json={"scopes": ["merchant:read"], "expires_in_seconds": 3600},
        )
        assert new_key.status_code == 201
        assert new_key.json()["expires_at"] is not None
        limited_auth = {"Authorization": f"Bearer {new_key.json()['api_key']}"}
        forbidden = client.get("/api/v1/merchants/me/api-keys", headers=limited_auth)
        assert forbidden.status_code == 403
        assert forbidden.json()["error"]["code"] == "INSUFFICIENT_API_KEY_SCOPE"
        with SessionLocal() as db:
            expiring_record = db.query(ApiKey).filter_by(
                key_prefix=new_key.json()["api_key_prefix"]
            ).one()
            expiring_record.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
            db.commit()
        expired = client.get(f"/api/v1/merchants/{merchant_id}", headers=limited_auth)
        assert expired.status_code == 401
        assert expired.json()["error"]["code"] == "API_KEY_EXPIRED"

        revoked = client.delete(
            f"/api/v1/merchants/me/api-keys/{new_key.json()['api_key_id']}",
            headers=auth,
        )
        assert revoked.status_code == 204
        after_revoke = client.get(f"/api/v1/merchants/{merchant_id}", headers=limited_auth)
        assert after_revoke.status_code == 401
    finally:
        _clear_database()


def test_pending_registration_does_not_reserve_a_merchant_domain(monkeypatch):
    _clear_database()
    try:
        key = Ed25519PrivateKey.generate()
        public_key = key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        payload = {
            "display_name": "Pending Merchant",
            "domain": "claim-race.example.com",
            "signing_key_id": "primary",
            "signing_public_key": base64.b64encode(public_key).decode("ascii"),
        }
        first = client.post("/api/v1/merchants", json=payload)
        second = client.post("/api/v1/merchants", json=payload)
        assert first.status_code == 201
        assert second.status_code == 201
        assert first.json()["status"] == "PENDING"
        assert second.json()["status"] == "PENDING"
        assert first.json()["merchant_pk"] != second.json()["merchant_pk"]

        first_auth = {"Authorization": f"Bearer {first.json()['api_key']}"}
        second_auth = {"Authorization": f"Bearer {second.json()['api_key']}"}
        first_challenge = client.post(
            "/api/v1/merchants/me/identity-challenges", headers=first_auth
        ).json()
        second_challenge = client.post(
            "/api/v1/merchants/me/identity-challenges", headers=second_auth
        ).json()
        from app.services import merchant_identity
        monkeypatch.setattr(
            merchant_identity,
            "lookup_txt_records",
            lambda name: [first_challenge["txt_value"], second_challenge["txt_value"]],
        )
        async def fake_https(domain, merchant_id, challenge_id, challenge_value, expires_at):
            return challenge_value in {
                first_challenge["txt_value"], second_challenge["txt_value"]
            }
        from app.api.routes import merchants as merchant_routes
        monkeypatch.setattr(merchant_routes, "verify_https_challenge", fake_https)
        first_verified = client.post(
            f"/api/v1/merchants/me/identity-challenges/{first_challenge['challenge_id']}/verify",
            headers=first_auth,
            json={"challenge_value": first_challenge["txt_value"]},
        )
        second_verified = client.post(
            f"/api/v1/merchants/me/identity-challenges/{second_challenge['challenge_id']}/verify",
            headers=second_auth,
            json={"challenge_value": second_challenge["txt_value"]},
        )
        assert first_verified.status_code == 200
        assert second_verified.status_code == 200
        assert first_verified.json()["identity_status"] == "DOMAIN_CONTROL_VERIFIED"
        assert second_verified.json()["identity_status"] == "DOMAIN_CONTROL_VERIFIED"
        assert first_verified.json()["merchant_status"] == "PENDING"
        assert second_verified.json()["merchant_status"] == "PENDING"
    finally:
        _clear_database()
