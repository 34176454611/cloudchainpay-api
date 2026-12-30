import base64

import pytest
from pydantic import ValidationError

from app.schemas.merchant import MerchantCreate
from app.services.api_keys import generate_api_key, hash_api_key


def test_merchant_payload_canonicalizes_domain_and_accepts_ed25519_key():
    public_key = base64.b64encode(bytes(range(32))).decode("ascii")
    payload = MerchantCreate(
        display_name="Example Merchant",
        domain="Merchant.Example.COM.",
        signing_key_id="primary-2026",
        signing_public_key=public_key,
    )
    assert payload.domain == "merchant.example.com"


def test_merchant_payload_rejects_ip_address():
    public_key = base64.b64encode(bytes(range(32))).decode("ascii")
    with pytest.raises(ValidationError):
        MerchantCreate(
            display_name="Example",
            domain="192.0.2.10",
            signing_key_id="primary",
            signing_public_key=public_key,
        )


def test_api_key_is_random_and_only_hash_is_persisted():
    first, prefix, digest = generate_api_key()
    second, _, _ = generate_api_key()
    assert first != second
    assert first.startswith("ccp_live_")
    assert prefix.startswith("ccp_live_")
    assert len(digest) == 64
    assert digest == hash_api_key(first)
    assert first not in digest
