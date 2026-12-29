import base64
import hashlib
import re
import unicodedata
from datetime import datetime, timezone

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from reference.payment_id import derive_payment_id
from reference.recipient_commitment import derive_recipient_commitment

HASH_DOMAIN = b"CCP-INTENT-HASH-V1\\x00"
SIGN_DOMAIN = b"CCP-INTENT-SIGN-V1\\x00"
KEY_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
NONCE_RE = re.compile(r"^[0-9a-f]{32}$")
MERCHANT_ID_RE = re.compile(
    r"^dns:(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def validate_intent(intent: dict, expected_merchant_id: str, expected_key_id: str) -> None:
    _require(isinstance(intent, dict), "intent must be an object")
    required = {
        "protocol_version", "merchant_id", "payment_id", "order_reference",
        "order_nonce", "payment_nonce", "payment_options", "issued_at", "expires_at",
    }
    allowed = required | {"replaces_payment_id"}
    _require(required.issubset(intent) and set(intent).issubset(allowed),
             "Payment Intent has missing or unsupported fields")
    _require(intent["protocol_version"] == "0.1", "unsupported protocol version")
    merchant_id = intent["merchant_id"]
    _require(isinstance(merchant_id, str) and MERCHANT_ID_RE.fullmatch(merchant_id) is not None,
             "Merchant ID is not canonical v0.1 DNS form")
    _require(merchant_id == expected_merchant_id, "Merchant ID does not match authenticated merchant")
    _require(isinstance(intent["order_reference"], str) and 1 <= len(intent["order_reference"]) <= 256,
             "order_reference must contain 1 through 256 characters")
    _require(unicodedata.normalize("NFC", intent["order_reference"]) == intent["order_reference"],
             "order_reference must be Unicode NFC")
    for field in ("order_nonce", "payment_nonce"):
        _require(isinstance(intent[field], str) and NONCE_RE.fullmatch(intent[field]) is not None,
                 f"{field} must be 32 lowercase hexadecimal characters")
    expected_id = derive_payment_id(
        merchant_id, intent["order_reference"], bytes.fromhex(intent["order_nonce"])
    )
    _require(intent["payment_id"] == expected_id, "payment_id does not match CP-ENC-1 derivation")
    if "replaces_payment_id" in intent:
        _require(isinstance(intent["replaces_payment_id"], str)
                 and re.fullmatch(r"ccp1_[0-9a-f]{64}", intent["replaces_payment_id"]) is not None
                 and intent["replaces_payment_id"] != expected_id,
                 "replaces_payment_id is invalid")
    options = intent["payment_options"]
    _require(isinstance(options, list) and 1 <= len(options) <= 16,
             "payment_options must contain 1 through 16 options")
    option_ids = []
    option_fields = {
        "option_id", "chain_ref", "chain_profile_ref", "asset_ref", "recipient",
        "amount_base_units", "binding_profile", "finality_profile", "recipient_commitment",
    }
    for option in options:
        _require(isinstance(option, dict) and set(option) == option_fields,
                 "payment option has missing or unsupported fields")
        option_id = option["option_id"]
        _require(isinstance(option_id, str) and 1 <= len(option_id) <= 128,
                 "option_id is invalid")
        option_ids.append(option_id)
        chain_ref = option["chain_ref"]
        _require(isinstance(chain_ref, str)
                 and re.fullmatch(r"[a-z0-9][a-z0-9:._-]{0,127}", chain_ref) is not None,
                 "chain_ref is not canonical")
        recipient = option["recipient"]
        _require(isinstance(recipient, str) and 1 <= len(recipient) <= 512,
                 "recipient is invalid")
        amount = option["amount_base_units"]
        _require(isinstance(amount, str) and len(amount) <= 128
                 and re.fullmatch(r"[1-9][0-9]*", amount) is not None,
                 "amount_base_units must be a positive integer string")
        for field in ("binding_profile", "finality_profile"):
            _require(isinstance(option[field], str) and 1 <= len(option[field]) <= 256,
                     f"{field} is invalid")
        chain_profile = option["chain_profile_ref"]
        _require(isinstance(chain_profile, dict)
                 and set(chain_profile) == {"profile_id", "profile_version", "profile_hash"},
                 "chain_profile_ref must have exactly three fields")
        _require(re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,63}", chain_profile["profile_id"] or "") is not None,
                 "Chain Profile ID is invalid")
        _require(re.fullmatch(r"[0-9]+\\.[0-9]+\\.[0-9]+", chain_profile["profile_version"] or "") is not None,
                 "Chain Profile version is invalid")
        _require(re.fullmatch(r"[0-9a-f]{64}", chain_profile["profile_hash"] or "") is not None,
                 "Chain Profile hash is invalid")
        asset = option["asset_ref"]
        asset_fields = {"profile_id", "profile_version", "profile_hash", "standard", "identifier", "decimals"}
        _require(isinstance(asset, dict) and set(asset) == asset_fields,
                 "asset_ref has missing or unsupported fields")
        _require(re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,95}", asset["profile_id"] or "") is not None,
                 "Asset Profile ID is invalid")
        _require(re.fullmatch(r"[0-9]+\\.[0-9]+\\.[0-9]+", asset["profile_version"] or "") is not None,
                 "Asset Profile version is invalid")
        _require(re.fullmatch(r"[0-9a-f]{64}", asset["profile_hash"] or "") is not None,
                 "Asset Profile hash is invalid")
        _require(asset["standard"] in {"erc20", "trc20", "native"},
                 "asset standard is unsupported")
        _require(isinstance(asset["identifier"], str) and 1 <= len(asset["identifier"]) <= 512,
                 "asset identifier is invalid")
        decimals = asset["decimals"]
        _require(isinstance(decimals, int) and not isinstance(decimals, bool) and 0 <= decimals <= 255,
                 "asset decimals must be an integer from 0 through 255")
        commitment = option["recipient_commitment"]
        _require(isinstance(commitment, str)
                 and re.fullmatch(r"[0-9a-f]{64}", commitment) is not None
                 and commitment == derive_recipient_commitment(chain_ref, recipient),
                 "recipient_commitment does not match chain and recipient")
    _require(len(option_ids) == len(set(option_ids)), "payment option IDs must be unique")
    for field in ("issued_at", "expires_at"):
        value = intent[field]
        _require(isinstance(value, str)
                 and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value) is not None,
                 f"{field} must use UTC second precision")
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    issued = datetime.strptime(intent["issued_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    expires = datetime.strptime(intent["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    _require(expires > issued, "expires_at must be later than issued_at")
    _require(expires > datetime.now(timezone.utc), "Payment Intent has expired")
    _require(intent["issued_at"] <= datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
             "Payment Intent issued_at is in the future")
    _require(len(rfc8785.dumps(intent)) > 0, "intent cannot be canonicalized")


def compute_intent_hash(intent: dict) -> bytes:
    return hashlib.sha256(HASH_DOMAIN + rfc8785.dumps(intent)).digest()


def verify_intent_signature(intent: dict, envelope: dict, public_key_b64: str,
                             expected_key_id: str) -> str:
    _require(isinstance(envelope, dict)
             and set(envelope) == {"signature_version", "signature_algorithm", "key_id", "intent_hash", "signature"},
             "signature envelope has missing or unsupported fields")
    _require(envelope["signature_version"] == "0.1" and envelope["signature_algorithm"] == "Ed25519",
             "unsupported signature envelope")
    key_id = envelope["key_id"]
    _require(key_id == expected_key_id and KEY_ID_RE.fullmatch(key_id or "") is not None,
             "signature key_id does not match merchant signing key")
    digest = compute_intent_hash(intent)
    _require(envelope["intent_hash"] == digest.hex(), "Intent Hash mismatch")
    try:
        signature = base64.b64decode(envelope["signature"], validate=True)
        public_key = base64.b64decode(public_key_b64, validate=True)
        _require(len(signature) == 64 and base64.b64encode(signature).decode("ascii") == envelope["signature"],
                 "signature must be canonical Base64 of 64 bytes")
        _require(len(public_key) == 32, "merchant public key must be 32 bytes")
        message = SIGN_DOMAIN + digest + len(key_id.encode("ascii")).to_bytes(2, "big") + key_id.encode("ascii")
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
    except (ValueError, InvalidSignature) as exc:
        raise ValueError("merchant Ed25519 signature is invalid") from exc
    return digest.hex()


def parse_timestamp(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
