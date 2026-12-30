import json

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import require_scope
from app.api.request_utils import read_limited_body
from app.db.session import get_db
from app.models.merchant import Merchant
from app.models.payment_intent import PaymentIntent
from app.models.payment_verification import PaymentVerificationAttempt
from app.schemas.payment_intent import (
    PaymentIntentCreated,
    PaymentVerificationRequest,
    PaymentIntentEnvelope,
    PaymentIntentRead,
)
from app.services.verification import verify_payment_option
from app.services.payment_status import aggregate_verification_status
from app.services.payment_intents import (
    parse_timestamp,
    validate_intent,
    verify_intent_signature,
)

router = APIRouter(prefix="/payments", tags=["payment intents"])


def _serialize(record: PaymentIntent) -> PaymentIntentRead:
    intent = record.envelope["intent"]
    return PaymentIntentRead(
        payment_id=record.payment_id,
        merchant_id=intent["merchant_id"],
        order_reference=record.order_reference,
        intent_hash=record.intent_hash,
        status=record.status,
        verification_status=record.verification_status,
        issued_at=intent["issued_at"],
        expires_at=intent["expires_at"],
        envelope=record.envelope,
    )


@router.post(
    "/intents",
    response_model=PaymentIntentCreated,
    status_code=201,
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "required": ["intent", "signature"],
                        "properties": {
                            "intent": {"type": "object", "description": "Protocol v0.1 Payment Intent"},
                            "signature": {"type": "object", "description": "Ed25519 Intent signature envelope"},
                        },
                    }
                }
            },
        }
    },
)
async def create_payment_intent(
    request: Request,
    merchant: Merchant = Depends(require_scope("payment_intent:create")),
    db: Session = Depends(get_db),
):
    try:
        raw_body = await read_limited_body(request, 64 * 1024, "PAYMENT_INTENT_TOO_LARGE")

        def reject_duplicate_pairs(pairs):
            parsed = {}
            for key, value in pairs:
                if key in parsed:
                    raise ValueError("duplicate JSON object key")
                parsed[key] = value
            return parsed

        parsed = json.loads(raw_body.decode("utf-8"), object_pairs_hook=reject_duplicate_pairs)
        payload = PaymentIntentEnvelope.model_validate(parsed)
        validate_intent(payload.intent, merchant.merchant_id, merchant.signing_key_id)
        digest = verify_intent_signature(
            payload.intent,
            payload.signature,
            merchant.signing_public_key,
            merchant.signing_key_id,
        )
    except (ValueError, TypeError, KeyError) as exc:
        raise HTTPException(
            status_code=422,
            detail={"code": "INVALID_PAYMENT_INTENT", "message": str(exc)},
        ) from exc

    payment_id = payload.intent["payment_id"]
    order_reference = payload.intent["order_reference"]
    existing_order = db.scalar(
        select(PaymentIntent).where(
            PaymentIntent.merchant_pk == merchant.id,
            PaymentIntent.order_reference == order_reference,
        )
    )
    if existing_order is not None:
        if existing_order.intent_hash == digest:
            return JSONResponse(
                status_code=200,
                content=PaymentIntentCreated(
                    payment_id=existing_order.payment_id,
                    intent_hash=existing_order.intent_hash,
                    status=existing_order.status,
                    verification_status=existing_order.verification_status,
                    created_at=existing_order.created_at.isoformat(),
                ).model_dump(),
            )
        raise HTTPException(status_code=409, detail={"code": "ORDER_REFERENCE_CONFLICT"})
    existing = db.scalar(select(PaymentIntent).where(PaymentIntent.payment_id == payment_id))
    if existing is not None:
        raise HTTPException(status_code=409, detail={"code": "PAYMENT_INTENT_ALREADY_EXISTS"})

    record = PaymentIntent(
        merchant_pk=merchant.id,
        payment_id=payment_id,
        order_reference=payload.intent["order_reference"],
        intent_hash=digest,
        envelope=payload.model_dump(mode="json"),
        status="CREATED",
        issued_at=parse_timestamp(payload.intent["issued_at"]),
        expires_at=parse_timestamp(payload.intent["expires_at"]),
    )
    db.add(record)
    try:
        db.commit()
        db.refresh(record)
    except IntegrityError as exc:
        db.rollback()
        existing_order = db.scalar(
            select(PaymentIntent).where(
                PaymentIntent.merchant_pk == merchant.id,
                PaymentIntent.order_reference == order_reference,
            )
        )
        if existing_order is not None:
            if existing_order.intent_hash == digest:
                return JSONResponse(
                    status_code=200,
                    content=PaymentIntentCreated(
                        payment_id=existing_order.payment_id,
                        intent_hash=existing_order.intent_hash,
                        status=existing_order.status,
                        verification_status=existing_order.verification_status,
                        created_at=existing_order.created_at.isoformat(),
                    ).model_dump(),
                )
            raise HTTPException(status_code=409, detail={"code": "ORDER_REFERENCE_CONFLICT"}) from exc
        raise HTTPException(
            status_code=409,
            detail={"code": "PAYMENT_INTENT_ALREADY_EXISTS"},
        ) from exc

    return PaymentIntentCreated(
        payment_id=record.payment_id,
        intent_hash=record.intent_hash,
        status=record.status,
        verification_status=record.verification_status,
        created_at=record.created_at.isoformat(),
    )


@router.get("/{payment_id}", response_model=PaymentIntentRead)
def get_payment_intent(
    payment_id: str,
    merchant: Merchant = Depends(require_scope("payment_intent:read")),
    db: Session = Depends(get_db),
):
    record = db.scalar(
        select(PaymentIntent).where(
            PaymentIntent.payment_id == payment_id,
            PaymentIntent.merchant_pk == merchant.id,
        )
    )
    if record is None:
        raise HTTPException(status_code=404, detail={"code": "PAYMENT_INTENT_NOT_FOUND"})
    return _serialize(record)


@router.get("/{payment_id}/status")
def get_payment_intent_status(
    payment_id: str,
    merchant: Merchant = Depends(require_scope("payment_intent:read")),
    db: Session = Depends(get_db),
):
    record = db.scalar(
        select(PaymentIntent).where(
            PaymentIntent.payment_id == payment_id,
            PaymentIntent.merchant_pk == merchant.id,
        )
    )
    if record is None:
        raise HTTPException(status_code=404, detail={"code": "PAYMENT_INTENT_NOT_FOUND"})
    return {
        "payment_id": record.payment_id,
        "intent_status": record.status,
        "verification_status": record.verification_status,
        "payment_status": "PAID" if record.verification_status == "VERIFIED" else "UNCONFIRMED",
    }



@router.post("/{payment_id}/verify")
async def verify_payment(
    payment_id: str,
    payload: PaymentVerificationRequest,
    merchant: Merchant = Depends(require_scope("payment_intent:verify")),
    db: Session = Depends(get_db),
):
    record = db.scalar(
        select(PaymentIntent).where(
            PaymentIntent.payment_id == payment_id,
            PaymentIntent.merchant_pk == merchant.id,
        )
    )
    if record is None:
        raise HTTPException(status_code=404, detail={"code": "PAYMENT_INTENT_NOT_FOUND"})
    option = next(
        (item for item in record.envelope["intent"]["payment_options"]
         if item["option_id"] == payload.option_id),
        None,
    )
    if option is None:
        raise HTTPException(status_code=422, detail={"code": "PAYMENT_OPTION_NOT_FOUND"})
    if option["chain_ref"] == "eip155:1":
        valid_txid = len(payload.transaction_id) == 66 and payload.transaction_id.startswith("0x")
        valid_txid = valid_txid and all(c in "0123456789abcdefABCDEF" for c in payload.transaction_id[2:])
    elif option["chain_ref"] == "tron:728126428":
        txid = payload.transaction_id[2:] if payload.transaction_id.startswith("0x") else payload.transaction_id
        valid_txid = len(txid) == 64 and all(c in "0123456789abcdefABCDEF" for c in txid)
    else:
        valid_txid = False
    if not valid_txid:
        raise HTTPException(status_code=422, detail={"code": "INVALID_TRANSACTION_ID"})
    report = await verify_payment_option(option, payload.transaction_id, payload.event_index)
    report = {
        **report,
        "option_id": payload.option_id,
        "transaction_id": payload.transaction_id,
        "event_index": payload.event_index,
    }
    attempt = PaymentVerificationAttempt(
        payment_intent_pk=record.id,
        option_id=payload.option_id,
        chain_ref=option["chain_ref"],
        transaction_id=payload.transaction_id,
        event_index=payload.event_index,
        status=report["status"],
        reason_code=report.get("reason_code"),
        report=report,
    )
    db.add(attempt)
    db.flush()
    attempts = db.scalars(
        select(PaymentVerificationAttempt)
        .where(PaymentVerificationAttempt.payment_intent_pk == record.id)
        .order_by(PaymentVerificationAttempt.created_at.desc())
    ).all()
    record.verification_status = aggregate_verification_status(
        record.envelope["intent"]["payment_options"], attempts
    )
    record.last_verification_report = report
    db.add(record)
    db.commit()
    return {
        "payment_id": payment_id,
        "option_id": payload.option_id,
        "transaction_id": payload.transaction_id,
        "event_index": payload.event_index,
        "status": report["status"],
        "verification_status": record.verification_status,
        "verification_policy": "cloudchainpay-mvp-v0.1",
        "verifier_capability": "CHAIN_OBSERVATION_WITH_PROFILE_AND_SOURCE_GATES",
        "report": report,
    }


@router.get("/{payment_id}/verifications")
def list_payment_verifications(
    payment_id: str,
    limit: int = Query(default=50, ge=1, le=100),
    merchant: Merchant = Depends(require_scope("payment_intent:read")),
    db: Session = Depends(get_db),
):
    record = db.scalar(
        select(PaymentIntent).where(
            PaymentIntent.payment_id == payment_id,
            PaymentIntent.merchant_pk == merchant.id,
        )
    )
    if record is None:
        raise HTTPException(status_code=404, detail={"code": "PAYMENT_INTENT_NOT_FOUND"})
    attempts = db.scalars(
        select(PaymentVerificationAttempt)
        .where(PaymentVerificationAttempt.payment_intent_pk == record.id)
        .order_by(PaymentVerificationAttempt.created_at.desc())
        .limit(limit)
    ).all()
    return [
        {
            "verification_id": str(attempt.id),
            "option_id": attempt.option_id,
            "chain_ref": attempt.chain_ref,
            "transaction_id": attempt.transaction_id,
            "event_index": attempt.event_index,
            "status": attempt.status,
            "reason_code": attempt.reason_code,
            "report": attempt.report,
            "created_at": attempt.created_at.isoformat(),
        }
        for attempt in attempts
    ]
