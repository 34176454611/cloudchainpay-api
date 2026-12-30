import base64
import copy

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jsonschema import Draft202012Validator

from app.services.merchant_identity_records import (
    compute_identity_record_hash,
    derive_merchant_id_hash,
    identity_signature_message,
    merchant_id_hash_hex,
    validate_identity_record,
    validate_identity_record_chain,
)

ANCHOR_SEED = bytes.fromhex("31" * 32)
MERCHANT_SEED = bytes.fromhex("41" * 32)


def public_hex(seed):
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ).hex()


def signed_record(version, previous_hash, challenge_id, challenge_value, issued_at):
    record = {
        "record_version": "0.1",
        "merchant_id": "dns:merchant.example",
        "identity_version": version,
        "previous_record_hash": previous_hash,
        "identity_anchor": {
            "algorithm": "Ed25519",
            "key_id": "identity-anchor-1",
            "public_key": public_hex(ANCHOR_SEED),
        },
        "registry_authority": {
            "chain_ref": "eip155:1",
            "registry_namespace_id": "aa" * 32,
            "registry_address": "0x" + "bb" * 20,
            "authority_address": "0x" + "11" * 20,
            "authority_epoch": 1,
            "authority_status": "ACTIVE",
        },
        "domain_binding": {
            "challenge_id": challenge_id,
            "challenge_value": challenge_value,
            "methods": ["https", "dns_txt"],
            "observed_at": "2026-12-28T00:00:00Z",
            "expires_at": "2026-12-29T00:00:00Z",
            "evidence_item_ids": ["https-" + challenge_id, "dns-" + challenge_id],
        },
        "merchant_signing_keys": [{
            "key_id": "merchant-key-1",
            "algorithm": "Ed25519",
            "public_key": public_hex(MERCHANT_SEED),
            "status": "ACTIVE",
            "valid_from": "2026-12-01T00:00:00Z",
        }],
        "issued_at": issued_at,
    }
    digest = compute_identity_record_hash(record)
    signature = Ed25519PrivateKey.from_private_bytes(ANCHOR_SEED).sign(
        identity_signature_message(digest, "identity-anchor-1")
    )
    record["signature"] = {
        "algorithm": "Ed25519",
        "key_id": "identity-anchor-1",
        "signature": base64.b64encode(signature).decode("ascii"),
    }
    return record


def test_protocol_merchant_id_hash_vector():
    assert merchant_id_hash_hex("dns:merchant.example") == (
        "29cb86df73e010879418e07cce0071da9bcb17d25b9d33e3f8e8327fd5dc3184"
    )
    assert len(derive_merchant_id_hash("dns:merchant.example")) == 32


def test_signed_identity_record_signature_and_schema():
    import json
    from pathlib import Path

    schema = json.loads(
        Path("app/schemas/merchant-identity-record.schema.json").read_text(encoding="utf-8")
    )
    record = signed_record(1, None, "challenge-1", "01" * 32, "2026-12-28T00:05:00Z")
    Draft202012Validator(schema).validate(record)
    result = validate_identity_record(record)
    assert result["identity_version"] == 1
    assert result["domain_binding_status"] == "EVIDENCE_REFERENCES_RECORDED_NOT_INDEPENDENTLY_VERIFIED"


def test_identity_record_chain_checks_predecessor_and_versions():
    first = signed_record(1, None, "challenge-1", "01" * 32, "2026-12-28T00:05:00Z")
    second = signed_record(
        2, compute_identity_record_hash(first).hex(), "challenge-2", "02" * 32,
        "2026-12-28T00:15:00Z",
    )
    result = validate_identity_record_chain([first, second])
    assert result["identity_version"] == 2
    assert result["expected_registry_event_type"] == "MerchantIdentityRecordUpdated"
    changed = copy.deepcopy(second)
    changed["previous_record_hash"] = "ff" * 32
    digest = compute_identity_record_hash(changed)
    signature = Ed25519PrivateKey.from_private_bytes(ANCHOR_SEED).sign(
        identity_signature_message(digest, "identity-anchor-1")
    )
    changed["signature"]["signature"] = base64.b64encode(signature).decode("ascii")
    try:
        validate_identity_record_chain([first, changed])
    except ValueError as exc:
        assert "predecessor hash" in str(exc)
    else:
        raise AssertionError("wrong predecessor hash was accepted")


def test_public_identity_verifier_reports_indeterminate_without_registry_proof():
    from fastapi.testclient import TestClient
    from app.main import app

    record = signed_record(1, None, "challenge-api", "03" * 32, "2026-12-28T00:05:00Z")
    response = TestClient(app).post(
        "/api/v1/merchants/identity/verify", json={"records": [record]}
    )
    assert response.status_code == 200
    assert response.json()["status"] == "INDETERMINATE"
    checks = {item["check"]: item["status"] for item in response.json()["checks"]}
    assert checks["identity_record_schema"] == "PASSED"
    assert checks["identity_anchor_signature_and_history"] == "PASSED"
    assert checks["domain_control_evidence"] == "NOT_VERIFIED"
    assert checks["registry_event_and_finality"] == "NOT_VERIFIED"

    tampered = copy.deepcopy(record)
    tampered["registry_authority"]["authority_epoch"] = 2
    rejected = TestClient(app).post(
        "/api/v1/merchants/identity/verify", json={"records": [tampered]}
    )
    assert rejected.status_code == 200
    assert rejected.json()["status"] == "REJECTED"


def test_intent_signature_is_authorized_by_anchor_signed_identity_snapshot():
    from app.services.merchant_identity_records import authorize_intent_signature
    from app.services.payment_intents import compute_intent_hash, derive_payment_id

    record = signed_record(1, None, "challenge-auth", "04" * 32, "2026-12-28T00:05:00Z")
    intent = {
        "protocol_version": "0.1",
        "merchant_id": "dns:merchant.example",
        "order_reference": "order-identity-auth",
        "order_nonce": "05" * 16,
        "payment_nonce": "06" * 16,
        "issued_at": "2026-12-28T00:06:00Z",
        "expires_at": "2026-12-28T00:20:00Z",
    }
    intent["payment_id"] = derive_payment_id(
        intent["merchant_id"], intent["order_reference"], bytes.fromhex(intent["order_nonce"])
    )
    digest = compute_intent_hash(intent)
    key_id = "merchant-key-1"
    message = b"CCP-INTENT-SIGN-V1\x00" + digest + len(key_id).to_bytes(2, "big") + key_id.encode()
    signature = Ed25519PrivateKey.from_private_bytes(MERCHANT_SEED).sign(message)
    envelope = {
        "signature_version": "0.1",
        "signature_algorithm": "Ed25519",
        "key_id": key_id,
        "intent_hash": digest.hex(),
        "signature": base64.b64encode(signature).decode("ascii"),
    }
    result = authorize_intent_signature(intent, envelope, [record])
    assert result["authorized"] is True
    assert result["identity_snapshot_version"] == 1
    assert result["trusted_issuance_time"] is False
    from fastapi.testclient import TestClient
    from app.main import app
    response = TestClient(app).post(
        "/api/v1/merchants/identity/verify",
        json={"records": [record], "intent": intent, "signature": envelope},
    )
    assert response.status_code == 200
    assert response.json()["status"] == "INDETERMINATE"
    checks = {item["check"]: item["status"] for item in response.json()["checks"]}
    assert checks["intent_signer_authorization"] == "PASSED"
    assert response.json()["intent_authorization"]["authorized"] is True


def test_domain_binding_reacquisition_requires_matching_dns_and_https(monkeypatch):
    import asyncio
    from app.services import merchant_identity

    challenge_value = "ab" * 32
    binding = {
        "challenge_id": "challenge-live",
        "challenge_value": challenge_value,
        "methods": ["https", "dns_txt"],
        "observed_at": "2026-12-29T00:00:00Z",
        "expires_at": "2099-12-29T00:00:00Z",
        "evidence_item_ids": ["https-live", "dns-live"],
    }
    monkeypatch.setattr(
        merchant_identity, "lookup_txt_records", lambda name: [challenge_value]
    )
    async def valid_https(domain, merchant_id, challenge_id, value, expires_at):
        return value == challenge_value
    monkeypatch.setattr(merchant_identity, "verify_https_challenge", valid_https)
    assert asyncio.run(
        merchant_identity.verify_domain_binding("dns:merchant.example", binding)
    ) is True

    monkeypatch.setattr(merchant_identity, "lookup_txt_records", lambda name: [])
    assert asyncio.run(
        merchant_identity.verify_domain_binding("dns:merchant.example", binding)
    ) is False
