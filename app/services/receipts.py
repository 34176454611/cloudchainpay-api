import hashlib
import uuid
from datetime import datetime, timezone

import rfc8785

from app.profiles.catalog import validate_payment_option_profiles


def _canonical_bytes(value: dict) -> bytes:
    return rfc8785.dumps(value)


def _manifest_entry(path: str, role: str, value: dict) -> dict:
    content = _canonical_bytes(value)
    return {
        "path": path,
        "media_type": "application/json",
        "byte_length": len(content),
        "hash_algorithm": "SHA-256",
        "content_hash": hashlib.sha256(content).hexdigest(),
        "role": role,
        "required": True,
    }


def build_preliminary_receipt(
    intent_envelope: dict,
    merchant: dict,
    option: dict,
    transaction_id: str,
    event_index: int,
    verification_report: dict | None = None,
) -> dict:
    chain, asset = validate_payment_option_profiles(option)
    intent = intent_envelope["intent"]
    signature = intent_envelope["signature"]
    now = datetime.now(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")
    settlement = {
        "chain_ref": option["chain_ref"],
        "transaction_id": transaction_id,
        "event_index": event_index,
        "asset_ref": option["asset_ref"],
        "recipient": option["recipient"],
        "amount_base_units": option["amount_base_units"],
        "evidence_status": "UNVERIFIED",
    }
    binding = {
        "mode": "ADDRESS_BINDING",
        "status": "NOT_EVALUATED",
        "expected_recipient": option["recipient"],
        "expected_asset": option["asset_ref"],
        "expected_amount_base_units": option["amount_base_units"],
        "transfer_locator": {
            "chain_ref": option["chain_ref"],
            "transaction_id": transaction_id,
            "event_index": event_index,
        },
    }
    evidence_manifest = {
        "manifest_version": "0.1",
        "hash_algorithm": "SHA-256",
        "entries": [
            _manifest_entry("intent/intent.json", "payment_intent", intent),
            _manifest_entry("signatures/merchant-signature.json", "merchant_signature", signature),
            _manifest_entry("settlement/locator.json", "unverified_settlement_locator", settlement),
        ],
    }
    return {
        "receipt_version": "0.1",
        "protocol_version": "0.1",
        "receipt_id": str(uuid.uuid4()),
        "receipt_revision": 1,
        "previous_revision_hash": None,
        "payment_id": intent["payment_id"],
        "merchant_id": intent["merchant_id"],
        "intent": intent,
        "intent_hash": signature["intent_hash"],
        "merchant_signature": signature,
        "merchant_key_reference": {
            "key_id": merchant["signing_key_id"],
            "signing_algorithm": "Ed25519",
            "public_key": merchant["signing_public_key"],
            "identity_status": merchant["identity_status"],
        },
        "selected_option_id": option["option_id"],
        "settlement": settlement,
        "binding": binding,
        "claim": {
            "status": "UNAVAILABLE",
            "reason_code": "REGISTRY_NOT_DEPLOYED",
        },
        "finality": {
            "chain_ref": option["chain_ref"],
            "profile_id": option["finality_profile"],
            "status": "UNAVAILABLE",
            "reason_code": "CHAIN_PROFILE_NOT_FROZEN",
        },
        "profile_context": {
            "chain_profile_id": chain["profile_id"],
            "chain_profile_version": chain["profile_version"],
            "chain_profile_status": chain["status"],
            "asset_profile_id": asset["profile_id"],
            "asset_profile_version": asset["profile_version"],
            "asset_profile_status": asset["status"],
        },
        "evidence_manifest": evidence_manifest,
        "source_records": [],
        "verification": [{
            "verifier": "CloudChainPay API",
            "verification_policy": "cloudchainpay-mvp-v0.1",
            "status": (verification_report or {}).get("status", "INDETERMINATE"),
            "report": verification_report,
            "issued_at": now,
            "checks": [
                {"check": "payment_id_derivation", "status": "PASSED"},
                {"check": "merchant_signature", "status": "PASSED"},
                {"check": "profile_eligibility", "status": "INDETERMINATE",
                 "reason": "Chain and Asset Profiles are candidate, not frozen."},
                {"check": "merchant_identity", "status": "INDETERMINATE",
                 "reason": "Merchant domain identity is not verified."},
                {"check": "blockchain_transfer", "status": "NOT_PERFORMED",
                 "reason": "Candidate profiles are not eligible for production verification."},
                {"check": "registry_claim", "status": "NOT_PERFORMED",
                 "reason": "No production Registry deployment is configured."},
                {"check": "finality", "status": "NOT_PERFORMED",
                 "reason": "Finality policy and evidence thresholds are not frozen."},
            ],
            "limitations": [
                "Transaction locator is merchant-supplied and has not been queried against a blockchain.",
                "This receipt is a preliminary evidence container, not proof of settlement.",
                "This API response is not an independent third-party verification.",
            ],
        }],
        "issued_at": now,
    }


def validate_manifest(receipt: dict) -> list[str]:
    errors = []
    manifest = receipt.get("evidence_manifest")
    if not isinstance(manifest, dict) or not isinstance(manifest.get("entries"), list):
        return ["evidence_manifest is missing or malformed"]
    expected = {
        "intent/intent.json": receipt.get("intent"),
        "signatures/merchant-signature.json": receipt.get("merchant_signature"),
        "settlement/locator.json": receipt.get("settlement"),
    }
    for path, value in expected.items():
        matches = [entry for entry in manifest["entries"] if entry.get("path") == path]
        if len(matches) != 1 or not isinstance(value, dict):
            errors.append(f"manifest entry missing or duplicated: {path}")
            continue
        content = _canonical_bytes(value)
        entry = matches[0]
        if entry.get("hash_algorithm") != "SHA-256":
            errors.append(f"unsupported manifest hash algorithm: {path}")
        elif entry.get("content_hash") != hashlib.sha256(content).hexdigest():
            errors.append(f"manifest content hash mismatch: {path}")
        elif entry.get("byte_length") != len(content):
            errors.append(f"manifest byte length mismatch: {path}")
    return errors
