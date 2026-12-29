import json
import re
import uuid
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import require_scope
from app.db.session import get_db
from app.models.merchant import Merchant
from app.models.payment_intent import PaymentIntent
from app.models.receipt import Receipt
from app.profiles.catalog import validate_payment_option_profiles
from app.schemas.receipt import ReceiptCreateRequest, ReceiptCreated, ReceiptVerifyRequest
from app.services.payment_intents import validate_intent, verify_intent_signature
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
    raw_body = await request.body()
    if len(raw_body) > 2 * 1024 * 1024:
        raise HTTPException(status_code=413, detail={"code": "RECEIPT_TOO_LARGE"})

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
        required = {
            "receipt_version", "protocol_version", "receipt_id", "receipt_revision",
            "payment_id", "merchant_id", "intent", "intent_hash", "merchant_signature",
            "merchant_key_reference", "evidence_manifest", "verification",
        }
        if not required.issubset(receipt):
            raise ValueError("receipt is missing required protocol fields")
        if receipt["receipt_version"] != "0.1" or receipt["protocol_version"] != "0.1":
            raise ValueError("unsupported receipt or protocol version")
        try:
            uuid.UUID(receipt["receipt_id"])
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("receipt_id must be a UUID") from exc
        if not isinstance(receipt["receipt_revision"], int) or receipt["receipt_revision"] < 1:
            raise ValueError("receipt_revision must be a positive integer")
        if receipt["merchant_id"] != receipt["intent"]["merchant_id"]:
            raise ValueError("receipt Merchant ID does not match signed Intent")
        key_ref = receipt["merchant_key_reference"]
        if key_ref["signing_algorithm"] != "Ed25519":
            raise ValueError("unsupported merchant signing algorithm")
        key_id = key_ref["key_id"]
        validate_intent(
            receipt["intent"], receipt["merchant_id"], key_id, require_unexpired=False
        )
        digest = verify_intent_signature(
            receipt["intent"], receipt["merchant_signature"], key_ref["public_key"], key_id
        )
        if digest != receipt["intent_hash"] or receipt["intent"]["payment_id"] != receipt["payment_id"]:
            raise ValueError("receipt intent binding or Intent Hash mismatch")
        manifest_errors = validate_manifest(receipt)
        if manifest_errors:
            raise ValueError("; ".join(manifest_errors))
        option_id = receipt.get("selected_option_id")
        options = receipt["intent"]["payment_options"]
        option = next((item for item in options if item["option_id"] == option_id), None)
        if option is None:
            raise ValueError("receipt selected option is not present in signed Intent")
        chain, asset = validate_payment_option_profiles(option)
        settlement = receipt["settlement"]
        binding = receipt["binding"]
        if settlement["evidence_status"] != "UNVERIFIED":
            raise ValueError("preliminary receipt must not claim verified settlement evidence")
        if binding["status"] != "NOT_EVALUATED":
            raise ValueError("preliminary receipt must not claim evaluated payment binding")
        if settlement["chain_ref"] != option["chain_ref"]:
            raise ValueError("receipt settlement ChainRef does not match signed option")
        if settlement["asset_ref"] != option["asset_ref"]:
            raise ValueError("receipt settlement AssetRef does not match signed option")
        if settlement["recipient"] != option["recipient"]:
            raise ValueError("receipt settlement recipient does not match signed option")
        if settlement["amount_base_units"] != option["amount_base_units"]:
            raise ValueError("receipt settlement amount does not match signed option")
        if (
            binding["mode"] != "ADDRESS_BINDING"
            or binding["expected_recipient"] != option["recipient"]
            or binding["expected_asset"] != option["asset_ref"]
            or binding["expected_amount_base_units"] != option["amount_base_units"]
        ):
            raise ValueError("receipt binding expectations do not match signed option")
        if (
            receipt["profile_context"]["chain_profile_id"] != chain["profile_id"]
            or receipt["profile_context"]["chain_profile_version"] != chain["profile_version"]
            or receipt["profile_context"]["asset_profile_id"] != asset["profile_id"]
            or receipt["profile_context"]["asset_profile_version"] != asset["profile_version"]
            or receipt["profile_context"]["chain_profile_status"] != chain["status"]
            or receipt["profile_context"]["asset_profile_status"] != asset["status"]
        ):
            raise ValueError("receipt profile context does not match exact profile references")
        if (
            not _transaction_id_valid(option["chain_ref"], settlement["transaction_id"])
            or not isinstance(settlement["event_index"], int)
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
    except (ValueError, TypeError, KeyError) as exc:
        return {
            "status": "REJECTED",
            "verification_policy": "cloudchainpay-mvp-v0.1",
            "checks": [{"check": "receipt_integrity_and_signature", "status": "FAILED", "reason": str(exc)}],
        }

    chain_report = await verify_payment_option(
        option, settlement["transaction_id"], settlement["event_index"]
    )
    checks = [
        {"check": "receipt_integrity_and_signature", "status": "PASSED"},
        {"check": "payment_id_derivation", "status": "PASSED"},
        {"check": "chain_profile_eligibility", "status": "INDETERMINATE",
         "profile_status": chain.get("status")},
        {"check": "asset_profile_eligibility", "status": "INDETERMINATE",
         "profile_status": asset.get("status")},
        {"check": "merchant_identity", "status": "INDETERMINATE",
         "reason": "Embedded key reference is not a domain identity proof."},
        {"check": "blockchain_transfer", "status": chain_report["status"],
         "report": chain_report},
        {"check": "registry_claim", "status": "NOT_PERFORMED",
         "reason": "Registry is not deployed."},
        {"check": "finality", "status": "NOT_PERFORMED",
         "reason": "Finality profile is not frozen."},
    ]
    return {
        "status": "INDETERMINATE",
        "verification_policy": "cloudchainpay-mvp-v0.1",
        "verifier_capability": "PARTIAL_RECEIPT_INTEGRITY_SIGNATURE_AND_CHAIN_OBSERVATION",
        "checks": checks,
        "limitations": [
            "Cryptographic validity of the embedded Intent does not prove merchant domain ownership.",
            "Any chain observation is limited to configured RPC sources and is not trusted until source independence and finality policies are frozen.",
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

    existing = db.scalar(
        select(Receipt).where(Receipt.payment_intent_pk == intent_record.id)
    )
    if existing is not None:
        raise HTTPException(status_code=409, detail={"code": "RECEIPT_ALREADY_ISSUED"})

    receipt_id = uuid.uuid4()
    try:
        validate_payment_option_profiles(option)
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
            intent_record.last_verification_report,
        )
        document["receipt_id"] = str(receipt_id)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail={"code": "INVALID_PROFILE_REFERENCE"}) from exc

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
