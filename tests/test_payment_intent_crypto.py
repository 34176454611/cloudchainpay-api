import base64
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.profiles.catalog import load_catalog, profile_content_hash
from app.services.receipts import build_preliminary_receipt, validate_manifest
from app.services.payment_intents import (
    compute_intent_hash,
    derive_payment_id,
    derive_recipient_commitment,
    validate_intent,
    verify_intent_signature,
)


def make_envelope():
    private = Ed25519PrivateKey.generate()
    public_raw = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    merchant_id = "dns:merchant.example.com"
    nonce = "01" * 16
    now = datetime.now(timezone.utc).replace(microsecond=0)
    issued = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    expires = (now + timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M:%SZ")
    chain_ref = "eip155:1"
    recipient = "0x1111111111111111111111111111111111111111"
    intent = {
        "protocol_version": "0.1",
        "merchant_id": merchant_id,
        "payment_id": derive_payment_id(merchant_id, "order-123", bytes.fromhex(nonce)),
        "order_reference": "order-123",
        "order_nonce": nonce,
        "payment_nonce": "02" * 16,
        "payment_options": [{
            "option_id": "ethereum-usdt",
            "chain_ref": chain_ref,
            "chain_profile_ref": {
                "profile_id": "eip155.ethereum-mainnet",
                "profile_version": "0.1.0",
                "profile_hash": profile_content_hash(load_catalog()["eip155.ethereum-mainnet"], "chain"),
            },
            "asset_ref": {
                "profile_id": "asset.usdt.ethereum",
                "profile_version": "0.1.0",
                "profile_hash": profile_content_hash(load_catalog()["asset.usdt.ethereum"], "asset"),
                "standard": "erc20",
                "identifier": "0xdac17f958d2ee523a2206206994597c13d831ec7",
                "decimals": 6,
            },
            "recipient": recipient,
            "amount_base_units": "2500000",
            "binding_profile": "evm-erc20-transfer-v0.1",
            "finality_profile": "ethereum-mainnet-finalized-v0.1",
            "recipient_commitment": derive_recipient_commitment(chain_ref, recipient),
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
        "issued_at": issued,
        "expires_at": expires,
    }
    digest = compute_intent_hash(intent)
    key_id = "merchant-key-1"
    message = b"CCP-INTENT-SIGN-V1\x00" + digest + len(key_id).to_bytes(2, "big") + key_id.encode()
    signature = private.sign(message)
    envelope = {
        "signature_version": "0.1",
        "signature_algorithm": "Ed25519",
        "key_id": key_id,
        "intent_hash": digest.hex(),
        "signature": base64.b64encode(signature).decode(),
    }
    return intent, envelope, base64.b64encode(public_raw).decode(), merchant_id, key_id


def test_protocol_v01_intent_signature_and_payment_id():
    intent, signature, public_key, merchant_id, key_id = make_envelope()
    validate_intent(intent, merchant_id, key_id)
    assert verify_intent_signature(intent, signature, public_key, key_id) == signature["intent_hash"]


def test_signature_tampering_is_rejected():
    intent, signature, public_key, merchant_id, key_id = make_envelope()
    signature["signature"] = base64.b64encode(bytes(64)).decode()
    validate_intent(intent, merchant_id, key_id)
    with pytest.raises(ValueError):
        verify_intent_signature(intent, signature, public_key, key_id)


def test_payment_id_cannot_be_replaced_by_arbitrary_value():
    intent, _, _, merchant_id, key_id = make_envelope()
    intent["payment_id"] = "ccp1_" + "0" * 64
    with pytest.raises(ValueError):
        validate_intent(intent, merchant_id, key_id)


def test_candidate_profiles_are_explicitly_not_production_frozen():
    chain = load_catalog()["eip155.ethereum-mainnet"]
    asset = load_catalog()["asset.usdt.ethereum"]
    tron_chain = load_catalog()["tron.mainnet"]
    tron_asset = load_catalog()["asset.usdt.tron"]
    assert chain["status"] == "candidate"
    assert asset["status"] == "candidate"
    assert tron_chain["status"] == "candidate"
    assert tron_asset["status"] == "candidate"


def test_recipient_commitment_is_chain_scoped():
    first = derive_recipient_commitment("eip155:1", "0x1111111111111111111111111111111111111111")
    second = derive_recipient_commitment("eip155:56", "0x1111111111111111111111111111111111111111")
    assert first != second


def test_preliminary_receipt_manifest_and_non_verified_status():
    intent, signature, public_key, merchant_id, key_id = make_envelope()
    envelope = {"intent": intent, "signature": signature}
    receipt = build_preliminary_receipt(
        envelope,
        {
            "signing_key_id": key_id,
            "signing_public_key": public_key,
            "identity_status": "UNVERIFIED",
        },
        intent["payment_options"][0],
        "0x" + "1" * 64,
        0,
    )
    assert receipt["verification"][0]["status"] == "INDETERMINATE"
    assert receipt["claim"]["status"] == "UNAVAILABLE"
    assert validate_manifest(receipt) == []


def test_receipt_manifest_detects_intent_tampering():
    intent, signature, public_key, merchant_id, key_id = make_envelope()
    receipt = build_preliminary_receipt(
        {"intent": intent, "signature": signature},
        {
            "signing_key_id": key_id,
            "signing_public_key": public_key,
            "identity_status": "UNVERIFIED",
        },
        intent["payment_options"][0],
        "0x" + "2" * 64,
        0,
    )
    receipt["intent"]["order_reference"] = "tampered"
    assert any("content hash" in error for error in validate_manifest(receipt))


def test_historical_intent_can_be_validated_after_expiry():
    intent, _, _, merchant_id, key_id = make_envelope()
    intent["issued_at"] = "2020-01-01T00:00:00Z"
    intent["expires_at"] = "2020-01-01T00:15:00Z"
    validate_intent(intent, merchant_id, key_id, require_unexpired=False)


def test_profile_hash_substitution_is_rejected():
    intent, _, _, merchant_id, key_id = make_envelope()
    intent["payment_options"][0]["chain_profile_ref"]["profile_hash"] = "0" * 64
    with pytest.raises(ValueError):
        validate_intent(intent, merchant_id, key_id)


def test_receipt_manifest_detects_settlement_locator_tampering():
    intent, signature, public_key, merchant_id, key_id = make_envelope()
    receipt = build_preliminary_receipt(
        {"intent": intent, "signature": signature},
        {
            "signing_key_id": key_id,
            "signing_public_key": public_key,
            "identity_status": "UNVERIFIED",
        },
        intent["payment_options"][0],
        "0x" + "3" * 64,
        0,
    )
    receipt["settlement"]["amount_base_units"] = "1"
    assert any("content hash" in error for error in validate_manifest(receipt))


def test_public_receipt_verifier_checks_integrity_and_returns_indeterminate():
    from fastapi.testclient import TestClient

    from app.main import app

    intent, signature, public_key, _, key_id = make_envelope()
    receipt = build_preliminary_receipt(
        {"intent": intent, "signature": signature},
        {
            "signing_key_id": key_id,
            "signing_public_key": public_key,
            "identity_status": "UNVERIFIED",
        },
        intent["payment_options"][0],
        "0x" + "4" * 64,
        0,
    )
    from app.services.receipt_crypto import attach_receipt_issuer_attestation
    attach_receipt_issuer_attestation(
        receipt, "cloudchainpay-api-test", "receipt-test-key", bytes(range(32)).hex()
    )
    response = TestClient(app).post("/api/v1/receipts/verify", json={"receipt": receipt})
    assert response.status_code == 200
    assert response.json()["status"] == "INDETERMINATE"
    assert response.json()["verifier_capability"] == "PARTIAL_RECEIPT_SCHEMA_HASH_SIGNATURE_AND_CHAIN_OBSERVATION"
    chain_check = next(
        check for check in response.json()["checks"] if check["check"] == "blockchain_transfer"
    )
    assert chain_check["status"] == "INDETERMINATE"
    assert chain_check["report"]["reason_code"] == "PROFILE_NOT_FROZEN"


def test_public_receipt_verifier_rejects_tampered_signature():
    from fastapi.testclient import TestClient

    from app.main import app

    intent, signature, public_key, _, key_id = make_envelope()
    receipt = build_preliminary_receipt(
        {"intent": intent, "signature": signature},
        {
            "signing_key_id": key_id,
            "signing_public_key": public_key,
            "identity_status": "UNVERIFIED",
        },
        intent["payment_options"][0],
        "0x" + "5" * 64,
        0,
    )
    from app.services.receipt_crypto import attach_receipt_issuer_attestation
    attach_receipt_issuer_attestation(
        receipt, "cloudchainpay-api-test", "receipt-test-key", bytes(range(32)).hex()
    )
    receipt["merchant_signature"]["signature"] = "A" * 86 + "=="
    response = TestClient(app).post("/api/v1/receipts/verify", json={"receipt": receipt})
    assert response.status_code == 200
    assert response.json()["status"] == "REJECTED"


def test_receipt_without_issuer_key_status_evidence_stays_indeterminate():
    from fastapi.testclient import TestClient

    from app.main import app
    from app.services.receipt_crypto import create_receipt_issuer_attestation

    intent, signature, public_key, _, key_id = make_envelope()
    receipt = build_preliminary_receipt(
        {"intent": intent, "signature": signature},
        {
            "signing_key_id": key_id,
            "signing_public_key": public_key,
            "identity_status": "UNVERIFIED",
        },
        intent["payment_options"][0],
        "0x" + "6" * 64,
        0,
    )
    receipt.update(create_receipt_issuer_attestation(
        receipt, "external-issuer", "external-key", bytes(range(32))
    ))
    response = TestClient(app).post("/api/v1/receipts/verify", json={"receipt": receipt})
    assert response.status_code == 200
    assert response.json()["status"] == "INDETERMINATE"
    issuer_check = next(
        check for check in response.json()["checks"]
        if check["check"] == "receipt_issuer_signature"
    )
    assert issuer_check["status"] == "INDETERMINATE"


def test_receipt_verification_attempt_lookup_is_bound_to_exact_transfer_locator():
    from pathlib import Path

    source = Path("app/api/routes/receipts.py").read_text(encoding="utf-8")
    lookup = source.split("verification_attempt = db.scalar(", 1)[1].split(")", 1)[0]
    assert "PaymentVerificationAttempt.option_id == payload.option_id" in lookup
    assert "PaymentVerificationAttempt.transaction_id == payload.transaction_id" in lookup
    assert "PaymentVerificationAttempt.event_index == payload.event_index" in lookup
