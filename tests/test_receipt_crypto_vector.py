import json
from pathlib import Path

from app.schemas.receipt_schema import validate_receipt_schema
from app.services.receipt_crypto import (
    canonicalize_receipt_content,
    compute_receipt_content_hash,
    create_receipt_issuer_attestation,
    verify_receipt_issuer_attestation,
)


def test_receipt_crypto_matches_protocol_v0_1_known_answer_vector():
    vector_path = Path(__file__).parent / "vectors" / "receipt-crypto-v0.1.json"
    vector = json.loads(vector_path.read_text(encoding="utf-8"))
    receipt = vector["receipt"]
    validate_receipt_schema(receipt)
    assert canonicalize_receipt_content(receipt).decode("utf-8") == vector["canonical_receipt_content_utf8"]
    assert compute_receipt_content_hash(receipt).hex() == vector["content_hash"]
    public_key = bytes.fromhex(vector["public_key_hex"])
    assert verify_receipt_issuer_attestation(receipt, public_key) is True

    attestation = create_receipt_issuer_attestation(
        receipt,
        vector["issuer_id"],
        vector["key_id"],
        bytes.fromhex(vector["test_only_private_seed_hex"]),
    )
    assert attestation["content_hash"]["value"] == vector["content_hash"]
    assert attestation["issuer_signature"]["signature"] == vector["signature_base64"]
