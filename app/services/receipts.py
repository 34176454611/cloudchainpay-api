import hashlib
import uuid
from datetime import datetime, timezone
from pathlib import PurePosixPath

import rfc8785

from app.profiles.catalog import validate_payment_option_profiles


def _canonical_bytes(value: dict) -> bytes:
    return rfc8785.dumps(value)


def _manifest_entry(item_id: str, path: str, value: dict) -> dict:
    content = _canonical_bytes(value)
    return {
        "item_id": item_id,
        "path": path,
        "media_type": "application/json",
        "byte_length": len(content),
        "hash_algorithm": "SHA-256",
        "content_hash": hashlib.sha256(content).hexdigest(),
        "external_reference": False,
    }


def build_preliminary_receipt(
    intent_envelope: dict,
    merchant: dict,
    option: dict,
    transaction_id: str,
    event_index: int,
    verification_report: dict | None = None,
) -> dict:
    validate_payment_option_profiles(option)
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
            _manifest_entry("intent", "intent/intent.json", intent),
            _manifest_entry("merchant-signature", "signatures/merchant-signature.json", signature),
            _manifest_entry("settlement-locator", "settlement/locator.json", settlement),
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
        "evidence_manifest": evidence_manifest,
        "source_records": [],
        "verification": [{
            "verifier": "CloudChainPay API",
            "verification_policy": "cloudchainpay-mvp-v0.1",
            "status": (verification_report or {}).get("status", "INDETERMINATE"),
            "issued_at": now,
            "report": verification_report,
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
                 "reason": "Finality profile and source-independence policy are not frozen."},
            ],
            "limitations": [
                "The settlement locator is merchant-supplied and is not proof of a transfer.",
                "The receipt is a preliminary evidence container, not proof of settlement.",
                "Issuer key authority and merchant domain identity are not independently anchored.",
            ],
        }],
        "issued_at": now,
    }


def validate_manifest(receipt: dict) -> list[str]:
    errors = []
    manifest = receipt.get("evidence_manifest")
    if not isinstance(manifest, dict):
        return ["evidence_manifest is missing or malformed"]
    if manifest.get("manifest_version") != "0.1" or manifest.get("hash_algorithm") != "SHA-256":
        return ["unsupported evidence manifest version or hash algorithm"]
    entries = manifest.get("entries")
    if not isinstance(entries, list):
        return ["evidence manifest entries must be an array"]
    expected = {
        "intent/intent.json": receipt.get("intent"),
        "signatures/merchant-signature.json": receipt.get("merchant_signature"),
        "settlement/locator.json": receipt.get("settlement"),
    }
    seen_ids, seen_paths = set(), set()
    found_paths = set()
    for entry in entries:
        if not isinstance(entry, dict):
            errors.append("manifest entry must be an object")
            continue
        required = {"item_id", "path", "byte_length", "hash_algorithm", "content_hash"}
        if not required.issubset(entry):
            errors.append("manifest entry is missing required fields")
            continue
        item_id, path = entry["item_id"], entry["path"]
        if not isinstance(item_id, str) or not item_id or item_id in seen_ids:
            errors.append("manifest item_id is empty or duplicated")
            continue
        seen_ids.add(item_id)
        if not isinstance(path, str) or not path or "\\" in path:
            errors.append("manifest path is not a canonical POSIX relative path")
            continue
        pure_path = PurePosixPath(path)
        if pure_path.is_absolute() or any(part in ("", ".", "..") for part in pure_path.parts) or pure_path.as_posix() != path:
            errors.append("manifest path is absolute or contains traversal segments")
            continue
        if path in seen_paths:
            errors.append("manifest path is duplicated")
            continue
        seen_paths.add(path)
        length = entry["byte_length"]
        if isinstance(length, bool) or not isinstance(length, int) or length < 0:
            errors.append(f"manifest byte_length is invalid: {path}")
            continue
        if entry["hash_algorithm"] != "SHA-256":
            errors.append(f"manifest hash algorithm is unsupported: {path}")
            continue
        content_hash = entry["content_hash"]
        if not isinstance(content_hash, str) or len(content_hash) != 64 or any(c not in "0123456789abcdef" for c in content_hash):
            errors.append(f"manifest content hash is malformed: {path}")
            continue
        if entry.get("external_reference", False):
            continue
        value = expected.get(path)
        if value is None:
            continue
        found_paths.add(path)
        content = _canonical_bytes(value)
        if len(content) != length or hashlib.sha256(content).hexdigest() != content_hash:
            errors.append(f"manifest content hash or byte length mismatch: {path}")
    for path in expected:
        matches = [entry for entry in entries if isinstance(entry, dict) and entry.get("path") == path]
        if len(matches) != 1 or path not in found_paths:
            errors.append(f"manifest entry missing, duplicated, or external: {path}")
    return errors
