import hashlib
import secrets

API_KEY_PREFIX = "ccp_live_"
DEFAULT_SCOPES = ["merchant:read", "merchant:manage", "payment_intent:create", "payment_intent:read", "api_key:manage", "receipt:create", "receipt:read", "payment_intent:verify"]


def generate_api_key() -> tuple[str, str, str]:
    secret = secrets.token_urlsafe(32)
    raw_key = API_KEY_PREFIX + secret
    prefix = raw_key[: len(API_KEY_PREFIX) + 8]
    digest = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
    return raw_key, prefix, digest


def hash_api_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
