import base64
import json
import re
import uuid
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import require_scope
from app.api.request_utils import read_limited_body
from app.core.config import get_settings
from app.db.session import get_db
from app.models.merchant import Merchant
from app.models.payment_intent import PaymentIntent
from app.models.receipt import Receipt
from app.models.payment_verification import PaymentVerificationAttempt
from app.profiles.catalog import validate_payment_option_profiles
from app.schemas.receipt import ReceiptCreateRequest, ReceiptCreated, ReceiptVerifyRequest
from app.schemas.receipt_schema import validate_receipt_schema
from app.services.payment_intents import validate_intent, verify_intent_signature
from app.services.receipt_crypto import (
    attach_receipt_issuer_attestation,
    compute_receipt_content_hash,
    verify_receipt_issuer_attestation,
)
from app.services.receipts import build_preliminary_receipt, validate_manifest
from app.services.verification import verify_payment_option

router = APIRouter(prefix="/receipts", tags=["receipts"])


def _transaction_id_valid(chain_ref: str, transaction_id: str) -> bool:
    if chain_ref == "eip155:1":
        return re.fullmatch(r"0x[0-9a-fA-F]{64}", transaction_id) is not None
    if chain_ref == "tron:728126428":
        return re.fullmatch(r"(?:0x)?[0-9a-fA-F]{64}", transaction_id) is not None
    return False


@router.post(
    "/verify",
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "required": ["receipt"],
                        "properties": {
                            "receipt": {"type": "object", "description": "Portable Payment Receipt"}
                        },
                    }
                }
            },
        }
    },
)
async def verify_receipt(request: Request):
    raw_body = await read_limited_body(request, 2 * 1024 * 1024, "RECEIPT_TOO_LARGE")

    def reject_duplicate_pairs(pairs):
        parsed = {}
        for key, value in pairs:
            if key in parsed:
                raise ValueError("duplicate JSON object key")
            parsed[key] = value
        return parsed

    try:
        parsed = json.loads(raw_body.decode("utf-8"), object_pairs_hook=reject_duplicate_pairs)
        payload = ReceiptVerifyRequest.model_validate(parsed)
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=422, detail={"code": "INVALID_RECEIPT_JSON"}) from exc

    receipt = payload.receipt
    try:
        validate_receipt_schema(receipt)
        issuer_signature = receipt["issuer_signature"]
        content_digest = compute_receipt_content_hash(receipt)
        if receipt["content_hash"]["value"] != content_digest.hex():
            raise ValueError("Receipt Content Hash does not match canonical receipt content")
        issuer_signature_status = "INDETERMINATE"
        key_evidence = receipt.get("issuer_key_status_evidence")
        if isinstance(key_evidence, dict) and key_evidence.get("public_key"):
            if (
                key_evidence.get("issuer_id") != issuer_signature["issuer_id"]
                or key_evidence.get("key_id") != issuer_signature["key_id"]
                or key_evidence.get("algorithm") != issuer_signature["algorithm"]
            ):
                raise ValueError("Receipt Issuer key-status evidence does not match signature envelope")
            public_key_b64 = key_evidence["public_key"]
            public_key_raw = base64.b64decode(public_key_b64, validate=True)
            if len(public_key_raw) != 32 or base64.b64encode(public_key_raw).decode("ascii") != public_key_b64:
                raise ValueError("Receipt Issuer public key must be canonical Base64 of 32 bytes")
            if not verify_receipt_issuer_attestation(receipt, public_key_raw):
                raise ValueError("Receipt Issuer Ed25519 signature is invalid")
            issuer_signature_status = "PASSED"

        key_ref = receipt["merchant_key_reference"]
        key_id = key_ref["key_id"]
        if key_ref["signing_algorithm"] != "Ed25519":
            raise ValueError("unsupported merchant signing algorithm")
        validate_intent(
            receipt["intent"], receipt["merchant_id"], key_id, require_unexpired=False
        )
        digest = verify_intent_signature(
            receipt["intent"], receipt["merchant_signature"], key_ref["public_key"], key_id
        )
        if (
            digest != receipt["intent_hash"]
            or receipt["intent"]["payment_id"] != receipt["payment_id"]
            or receipt["intent"]["merchant_id"] != receipt["merchant_id"]
        ):
            raise ValueError("receipt Intent binding or Intent Hash mismatch")

        manifest_errors = validate_manifest(receipt)
        if manifest_errors:
            raise ValueError("; ".join(manifest_errors))

        settlement = receipt["settlement"]
        options = receipt["intent"]["payment_options"]
        matching_options = [
            option for option in options
            if option["chain_ref"] == settlement["chain_ref"]
            and option["asset_ref"] == settlement["asset_ref"]
            and option["recipient"] == settlement["recipient"]
            and option["amount_base_units"] == settlement["amount_base_units"]
        ]
        if len(matching_options) != 1:
            raise ValueError("receipt settlement does not identify exactly one signed Payment Option")
        option = matching_options[0]
        chain, asset = validate_payment_option_profiles(option)

        binding = receipt["binding"]
        if binding["mode"] != "ADDRESS_BINDING":
            raise ValueError("unsupported receipt payment binding mode")
        if (
            binding["expected_recipient"] != option["recipient"]
            or binding["expected_asset"] != option["asset_ref"]
            or binding["expected_amount_base_units"] != option["amount_base_units"]
        ):
            raise ValueError("receipt binding expectations do not match signed option")
        if (
            not _transaction_id_valid(option["chain_ref"], settlement["transaction_id"])
            or not isinstance(settlement["event_index"], int)
            or isinstance(settlement["event_index"], bool)
            or settlement["event_index"] < 0
        ):
            raise ValueError("receipt settlement locator is malformed")
        locator = binding["transfer_locator"]
        if (
            locator["chain_ref"] != settlement["chain_ref"]
            or locator["transaction_id"] != settlement["transaction_id"]
            or locator["event_index"] != settlement["event_index"]
        ):
            raise ValueError("receipt binding locator does not match settlement locator")
        chain_report = await verify_payment_option(
            option, settlement["transaction_id"], settlement["event_index"]
        )
    except (ValueError, TypeError, KeyError) as exc:
        return {
            "status": "REJECTED",
            "verification_policy": "cloudchainpay-mvp-v0.1",
            "checks": [{"check": "receipt_integrity_and_signature", "status": "FAILED", "reason": str(exc)}],
        }

    checks = [
        {"check": "receipt_schema_and_content_hash", "status": "PASSED"},
        {"check": "receipt_issuer_signature", "status": issuer_signature_status},
        {"check": "receipt_issuer_authority", "status": "INDETERMINATE",
         "reason": "Embedded issuer public key is not anchored to a trusted issuer registry."},
        {"check": "merchant_intent_signature", "status": "PASSED"},
        {"check": "payment_id_derivation", "status": "PASSED"},
        {"check": "chain_profile_eligibility", "status": "INDETERMINATE",
         "profile_status": chain.get("status")},
        {"check": "asset_profile_eligibility", "status": "INDETERMINATE",
         "profile_status": asset.get("status")},
        {"check": "merchant_identity", "status": "INDETERMINATE",
         "reason": "Embedded merchant key reference is not a domain identity proof."},
        {"check": "blockchain_transfer", "status": chain_report["status"],
         "report": chain_report},
        {"check": "registry_claim", "status": "NOT_PERFORMED",
         "reason": "Registry is not deployed."},
        {"check": "finality", "status": "NOT_PERFORMED",
         "reason": "Finality profile and source-independence policy are not frozen."},
    ]
    return {
        "status": "INDETERMINATE",
        "verification_policy": "cloudchainpay-mvp-v0.1",
        "verifier_capability": "PARTIAL_RECEIPT_SCHEMA_HASH_SIGNATURE_AND_CHAIN_OBSERVATION",
        "checks": checks,
        "limitations": [
            "The embedded Receipt Issuer key is cryptographically valid but has no independent trust anchor.",
            "Cryptographic validity of the embedded Intent does not prove merchant domain ownership.",
            "Current candidate profiles prevent production blockchain verification.",
            "No Registry claim or finality proof was verified.",
        ],
    }


@router.get("/{receipt_id}")
def get_receipt(
    receipt_id: UUID,
    merchant: Merchant = Depends(require_scope("receipt:read")),
    db: Session = Depends(get_db),
):
    record = db.scalar(
        select(Receipt)
        .join(PaymentIntent, Receipt.payment_intent_pk == PaymentIntent.id)
        .where(Receipt.id == receipt_id, PaymentIntent.merchant_pk == merchant.id)
    )
    if record is None:
        raise HTTPException(status_code=404, detail={"code": "RECEIPT_NOT_FOUND"})
    return record.receipt_document


@router.post("/payments/{payment_id}", response_model=ReceiptCreated, status_code=201)
def create_receipt(
    payment_id: str,
    payload: ReceiptCreateRequest,
    merchant: Merchant = Depends(require_scope("receipt:create")),
    db: Session = Depends(get_db),
):
    intent_record = db.scalar(
        select(PaymentIntent).where(
            PaymentIntent.payment_id == payment_id,
            PaymentIntent.merchant_pk == merchant.id,
        )
    )
    if intent_record is None:
        raise HTTPException(status_code=404, detail={"code": "PAYMENT_INTENT_NOT_FOUND"})
    option = next(
        (item for item in intent_record.envelope["intent"]["payment_options"]
         if item["option_id"] == payload.option_id),
        None,
    )
    if option is None:
        raise HTTPException(status_code=422, detail={"code": "PAYMENT_OPTION_NOT_FOUND"})
    if not _transaction_id_valid(option["chain_ref"], payload.transaction_id):
        raise HTTPException(status_code=422, detail={"code": "INVALID_TRANSACTION_ID"})
    try:
        validate_payment_option_profiles(option)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail={"code": "INVALID_PROFILE_REFERENCE"}) from exc

    existing = db.scalar(
        select(Receipt).where(Receipt.payment_intent_pk == intent_record.id)
    )
    if existing is not None:
        raise HTTPException(status_code=409, detail={"code": "RECEIPT_ALREADY_ISSUED"})

    settings = get_settings()
    if not all((
        settings.receipt_issuer_id,
        settings.receipt_issuer_key_id,
        settings.receipt_issuer_private_key_hex,
    )):
        raise HTTPException(
            status_code=503,
            detail={"code": "RECEIPT_ISSUER_NOT_CONFIGURED",
                    "message": "A persistent Receipt Issuer signing key must be configured."},
        )

    receipt_id = uuid.uuid4()
    try:
        document = build_preliminary_receipt(
            intent_record.envelope,
            {
                "signing_key_id": merchant.signing_key_id,
                "signing_public_key": merchant.signing_public_key,
                "identity_status": merchant.identity_status,
            },
            option,
            payload.transaction_id,
            payload.event_index,
            db.scalar(
                select(PaymentVerificationAttempt)
                .where(
                    PaymentVerificationAttempt.payment_intent_pk == intent_record.id,
                    PaymentVerificationAttempt.option_id == payload.option_id,
                )
                .order_by(PaymentVerificationAttempt.created_at.desc())
            ).report
            if db.scalar(
                select(PaymentVerificationAttempt)
                .where(
                    PaymentVerificationAttempt.payment_intent_pk == intent_record.id,
                    PaymentVerificationAttempt.option_id == payload.option_id,
                )
                .order_by(PaymentVerificationAttempt.created_at.desc())
            ) is not None
            else None,
        )
        document["receipt_id"] = str(receipt_id)
        attach_receipt_issuer_attestation(
            document,
            settings.receipt_issuer_id,
            settings.receipt_issuer_key_id,
            settings.receipt_issuer_private_key_hex,
        )
        validate_receipt_schema(document)
        manifest_errors = validate_manifest(document)
        if manifest_errors:
            raise ValueError("; ".join(manifest_errors))
    except ValueError as exc:
        raise HTTPException(
            status_code=503,
            detail={"code": "RECEIPT_ISSUER_OR_SCHEMA_CONFIGURATION_INVALID"},
        ) from exc

    record = Receipt(
        id=receipt_id,
        payment_intent_pk=intent_record.id,
        revision=1,
        verification_status=document["verification"][0]["status"],
        receipt_document=document,
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return ReceiptCreated(
        receipt_id=str(record.id),
        payment_id=payment_id,
        revision=record.revision,
        verification_status=record.verification_status,
        created_at=record.created_at.isoformat(),
    )
