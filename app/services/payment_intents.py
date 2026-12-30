import base64
import hashlib
import re
import unicodedata
from datetime import datetime, timezone

import rfc8785

from app.profiles.catalog import validate_payment_option_profiles
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HASH_DOMAIN = b"CCP-INTENT-HASH-V1\x00"
SIGN_DOMAIN = b"CCP-INTENT-SIGN-V1\x00"
PAYMENT_ID_DOMAIN = b"CLOUDCHAINPAY-PAYMENT-ID-V1"
RECIPIENT_DOMAIN = b"CLOUDCHAINPAY-RECIPIENT-COMMITMENT-V1"
KEY_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
NONCE_RE = re.compile(r"^[0-9a-f]{32}$")
PAYMENT_ID_RE = re.compile(r"^ccp1_[0-9a-f]{64}$")
MERCHANT_ID_RE = re.compile(
    r"^dns:(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)
TIMESTAMP_RE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def _encode_field(tag: int, value: bytes) -> bytes:
    _require(0 <= tag <= 255 and len(value) <= 0xFFFFFFFF, "invalid protocol field")
    return bytes((tag,)) + len(value).to_bytes(4, "big") + value


def derive_payment_id(merchant_id: str, order_reference: str, order_nonce: bytes) -> str:
    _require(isinstance(order_nonce, bytes) and len(order_nonce) == 16,
             "order_nonce must be exactly 16 raw bytes")
    preimage = b"".join((
        _encode_field(0x01, PAYMENT_ID_DOMAIN),
        _encode_field(0x02, merchant_id.encode("utf-8")),
        _encode_field(0x03, unicodedata.normalize("NFC", order_reference).encode("utf-8")),
        _encode_field(0x04, order_nonce),
    ))
    return "ccp1_" + hashlib.sha256(preimage).hexdigest()


def derive_recipient_commitment(chain_ref: str, recipient: str) -> str:
    preimage = b"".join((
        _encode_field(0x01, RECIPIENT_DOMAIN),
        _encode_field(0x02, chain_ref.encode("utf-8")),
        _encode_field(0x03, recipient.encode("utf-8")),
    ))
    return hashlib.sha256(preimage).hexdigest()


def _check_json_tree(value) -> None:
    if isinstance(value, float):
        raise ValueError("floating-point numbers are not permitted in Payment Intent v0.1")
    if isinstance(value, int) and not isinstance(value, bool):
        if abs(value) > 9007199254740991:
            raise ValueError("integer exceeds the I-JSON safe integer range")
    elif isinstance(value, list):
        for item in value:
            _check_json_tree(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("JSON object keys must be strings")
            _check_json_tree(item)
    elif value is not None and not isinstance(value, (str, bool)):
        raise ValueError("value is outside the JSON data model")


def validate_intent(
    intent: dict, expected_merchant_id: str, expected_key_id: str, require_unexpired: bool = True
) -> None:
    _require(isinstance(intent, dict), "intent must be an object")
    required = {
        "protocol_version", "merchant_id", "payment_id", "order_reference",
        "order_nonce", "payment_nonce", "payment_options", "issued_at", "expires_at",
    }
    _require(required.issubset(intent) and set(intent).issubset(required | {"replaces_payment_id"}),
             "Payment Intent has missing or unsupported fields")
    _require(intent["protocol_version"] == "0.1", "unsupported protocol version")
    merchant_id = intent["merchant_id"]
    _require(isinstance(merchant_id, str) and MERCHANT_ID_RE.fullmatch(merchant_id) is not None,
             "Merchant ID is not canonical v0.1 DNS form")
    _require(merchant_id == expected_merchant_id, "Merchant ID does not match authenticated merchant")
    order_reference = intent["order_reference"]
    _require(isinstance(order_reference, str) and 1 <= len(order_reference) <= 256,
             "order_reference must contain 1 through 256 characters")
    _require(unicodedata.normalize("NFC", order_reference) == order_reference,
             "order_reference must be Unicode NFC")
    _require(len(order_reference.encode("utf-8")) <= 256,
             "order_reference exceeds 256 UTF-8 bytes")
    for field in ("order_nonce", "payment_nonce"):
        _require(isinstance(intent[field], str) and NONCE_RE.fullmatch(intent[field]) is not None,
                 f"{field} must be 32 lowercase hexadecimal characters")
    expected_id = derive_payment_id(merchant_id, order_reference, bytes.fromhex(intent["order_nonce"]))
    _require(isinstance(intent["payment_id"], str)
             and PAYMENT_ID_RE.fullmatch(intent["payment_id"]) is not None
             and intent["payment_id"] == expected_id,
             "payment_id does not match CP-ENC-1 derivation")
    if "replaces_payment_id" in intent:
        _require(isinstance(intent["replaces_payment_id"], str)
                 and PAYMENT_ID_RE.fullmatch(intent["replaces_payment_id"]) is not None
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
                 "chain_profile_ref must contain exactly three fields")
        _require(isinstance(chain_profile["profile_id"], str)
                 and re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,63}", chain_profile["profile_id"]) is not None,
                 "Chain Profile ID is invalid")
        _require(isinstance(chain_profile["profile_version"], str)
                 and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", chain_profile["profile_version"]) is not None,
                 "Chain Profile version is invalid")
        _require(isinstance(chain_profile["profile_hash"], str)
                 and re.fullmatch(r"[0-9a-f]{64}", chain_profile["profile_hash"]) is not None,
                 "Chain Profile hash is invalid")
        asset = option["asset_ref"]
        asset_fields = {"profile_id", "profile_version", "profile_hash", "standard", "identifier", "decimals"}
        _require(isinstance(asset, dict) and set(asset) == asset_fields,
                 "asset_ref has missing or unsupported fields")
        _require(isinstance(asset["profile_id"], str)
                 and re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,95}", asset["profile_id"]) is not None,
                 "Asset Profile ID is invalid")
        _require(isinstance(asset["profile_version"], str)
                 and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", asset["profile_version"]) is not None,
                 "Asset Profile version is invalid")
        _require(isinstance(asset["profile_hash"], str)
                 and re.fullmatch(r"[0-9a-f]{64}", asset["profile_hash"]) is not None,
                 "Asset Profile hash is invalid")
        _require(asset["standard"] in {"erc20", "trc20", "native"}, "asset standard is unsupported")
        _require(isinstance(asset["identifier"], str) and 1 <= len(asset["identifier"]) <= 512,
                 "asset identifier is invalid")
        decimals = asset["decimals"]
        _require(isinstance(decimals, int) and not isinstance(decimals, bool) and 0 <= decimals <= 255,
                 "asset decimals must be an integer from 0 through 255")
        validate_payment_option_profiles(option)
        commitment = option["recipient_commitment"]
        _require(isinstance(commitment, str)
                 and re.fullmatch(r"[0-9a-f]{64}", commitment) is not None
                 and commitment == derive_recipient_commitment(chain_ref, recipient),
                 "recipient_commitment does not match chain and recipient")
    _require(len(option_ids) == len(set(option_ids)), "payment option IDs must be unique")
    parsed_times = {}
    for field in ("issued_at", "expires_at"):
        value = intent[field]
        _require(isinstance(value, str) and TIMESTAMP_RE.fullmatch(value) is not None,
                 f"{field} must use YYYY-MM-DDTHH:MM:SSZ")
        parsed_times[field] = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    _require(parsed_times["expires_at"] > parsed_times["issued_at"], "expires_at must be later than issued_at")
    if require_unexpired:
        _require(parsed_times["expires_at"] > now, "Payment Intent has expired")
    _require(parsed_times["issued_at"] <= now, "Payment Intent issued_at is in the future")
    _check_json_tree(intent)
    rfc8785.dumps(intent)


def compute_intent_hash(intent: dict) -> bytes:
    return hashlib.sha256(HASH_DOMAIN + rfc8785.dumps(intent)).digest()


def verify_intent_signature(intent: dict, envelope: dict, public_key_b64: str,
                            expected_key_id: str) -> str:
    required = {"signature_version", "signature_algorithm", "key_id", "intent_hash", "signature"}
    _require(isinstance(envelope, dict) and set(envelope) == required,
             "signature envelope has missing or unsupported fields")
    _require(envelope["signature_version"] == "0.1" and envelope["signature_algorithm"] == "Ed25519",
             "unsupported signature envelope")
    key_id = envelope["key_id"]
    _require(isinstance(key_id, str) and KEY_ID_RE.fullmatch(key_id) is not None
             and key_id == expected_key_id, "signature key_id does not match merchant key")
    digest = compute_intent_hash(intent)
    _require(envelope["intent_hash"] == digest.hex(), "Intent Hash mismatch")
    try:
        signature = base64.b64decode(envelope["signature"], validate=True)
        public_key = base64.b64decode(public_key_b64, validate=True)
        _require(len(signature) == 64 and base64.b64encode(signature).decode("ascii") == envelope["signature"],
                 "signature must be canonical Base64 of 64 bytes")
        _require(len(public_key) == 32, "merchant public key must be 32 bytes")
        _require(base64.b64encode(public_key).decode("ascii") == public_key_b64,
                 "merchant public key must use canonical Base64")
        key_id_bytes = key_id.encode("ascii")
        message = SIGN_DOMAIN + digest + len(key_id_bytes).to_bytes(2, "big") + key_id_bytes
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
    except (ValueError, InvalidSignature) as exc:
        raise ValueError("merchant Ed25519 signature is invalid") from exc
    return digest.hex()


def parse_timestamp(value: str) -> datetime:
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
