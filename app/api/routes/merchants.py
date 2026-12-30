import json
import hmac
import uuid
from pathlib import Path
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Header, HTTPException, Response
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from jsonschema import Draft202012Validator, ValidationError

from app.api.deps import require_scope
from app.core.config import get_settings
from app.db.session import get_db
from app.models.api_key import ApiKey
from app.models.merchant import Merchant
from app.models.merchant_identity_challenge import MerchantIdentityChallenge
from app.schemas.merchant import (
    ApiKeyCreate,
    MerchantCreate,
    MerchantCreated,
    MerchantRead,
    MerchantStatusUpdate,
    IdentityChallengeCreated,
    IdentityChallengeStatus,
    IdentityChallengeVerify,
    MerchantIdentityVerifyRequest,
)
from app.services.api_keys import DEFAULT_SCOPES, generate_api_key
from app.services.merchant_identity_records import (
    authorize_intent_signature,
    validate_identity_record_chain,
)
from app.services.merchant_identity import (
    challenge_value_matches,
    create_dns_challenge,
    verify_dns_challenge,
    verify_https_challenge,
    verify_domain_binding,
)

router = APIRouter(prefix="/merchants", tags=["merchants"])
IDENTITY_RECORD_SCHEMA = json.loads(
    (Path(__file__).resolve().parents[2] / "schemas" / "merchant-identity-record.schema.json")
    .read_text(encoding="utf-8")
)
IDENTITY_RECORD_VALIDATOR = Draft202012Validator(IDENTITY_RECORD_SCHEMA)


@router.post("", response_model=MerchantCreated, status_code=201)
def create_merchant(payload: MerchantCreate, db: Session = Depends(get_db)):
    merchant_id = f"dns:{payload.domain}"
    existing = db.scalar(select(Merchant).where(Merchant.merchant_id == merchant_id, Merchant.identity_status == "VERIFIED"))
    if existing is not None:
        raise HTTPException(status_code=409, detail={"code": "MERCHANT_ALREADY_EXISTS"})

    raw_key, key_prefix, key_hash = generate_api_key()
    merchant = Merchant(
        merchant_id=merchant_id,
        display_name=payload.display_name,
        signing_key_id=payload.signing_key_id,
        signing_public_key=payload.signing_public_key,
        status="PENDING",
        identity_status="UNVERIFIED",
    )
    db.add(merchant)
    try:
        db.flush()
        api_key = ApiKey(
            merchant_pk=merchant.id,
            key_prefix=key_prefix,
            key_hash=key_hash,
            scopes=DEFAULT_SCOPES,
            status="ACTIVE",
        )
        db.add(api_key)
        db.commit()
        db.refresh(merchant)
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail={"code": "MERCHANT_ALREADY_EXISTS"}) from exc

    return MerchantCreated(
        merchant_id=merchant.merchant_id,
        merchant_pk=merchant.id,
        display_name=merchant.display_name,
        status=merchant.status,
        identity_status=merchant.identity_status,
        signing_key_id=merchant.signing_key_id,
        api_key=raw_key,
        api_key_prefix=key_prefix,
        api_key_scopes=DEFAULT_SCOPES,
        created_at=merchant.created_at,
    )


@router.get("/{merchant_id}", response_model=MerchantRead)
def get_merchant(
    merchant_id: str,
    current: Merchant = Depends(require_scope("merchant:read")),
):
    if current.merchant_id != merchant_id:
        raise HTTPException(status_code=403, detail={"code": "MERCHANT_SCOPE_VIOLATION"})
    return current


@router.post("/me/api-keys", status_code=201)
def create_api_key(
    payload: ApiKeyCreate,
    current: Merchant = Depends(require_scope("api_key:manage")),
    db: Session = Depends(get_db),
):
    allowed = set(DEFAULT_SCOPES)
    requested = set(payload.scopes if payload.scopes is not None else DEFAULT_SCOPES)
    if not requested or not requested.issubset(allowed):
        raise HTTPException(status_code=422, detail={"code": "INVALID_API_KEY_SCOPES"})
    raw_key, prefix, digest = generate_api_key()
    record = ApiKey(
        merchant_pk=current.id,
        key_prefix=prefix,
        key_hash=digest,
        scopes=sorted(requested),
        status="ACTIVE",
        expires_at=(datetime.now(timezone.utc) + timedelta(seconds=payload.expires_in_seconds)
                    if payload.expires_in_seconds is not None else None),
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return {
        "api_key_id": str(record.id),
        "api_key": raw_key,
        "api_key_prefix": record.key_prefix,
        "scopes": record.scopes,
        "created_at": record.created_at.isoformat(),
        "expires_at": record.expires_at.isoformat() if record.expires_at else None,
    }


@router.get("/me/api-keys")
def list_api_keys(
    current: Merchant = Depends(require_scope("api_key:manage")),
    db: Session = Depends(get_db),
):
    records = db.scalars(
        select(ApiKey).where(ApiKey.merchant_pk == current.id).order_by(ApiKey.created_at.desc())
    ).all()
    return [
        {
            "api_key_id": str(item.id),
            "api_key_prefix": item.key_prefix,
            "scopes": item.scopes,
            "status": item.status,
            "created_at": item.created_at.isoformat(),
            "expires_at": item.expires_at.isoformat() if item.expires_at else None,
            "revoked_at": item.revoked_at.isoformat() if item.revoked_at else None,
            "last_used_at": item.last_used_at.isoformat() if item.last_used_at else None,
        }
        for item in records
    ]


@router.delete("/me/api-keys/{api_key_id}", status_code=204)
def revoke_api_key(
    api_key_id: uuid.UUID,
    current: Merchant = Depends(require_scope("api_key:manage")),
    db: Session = Depends(get_db),
):
    api_key = db.scalar(
        select(ApiKey).where(ApiKey.id == api_key_id, ApiKey.merchant_pk == current.id)
    )
    if api_key is None:
        raise HTTPException(status_code=404, detail={"code": "API_KEY_NOT_FOUND"})
    if api_key.revoked_at is None:
        api_key.status = "REVOKED"
        api_key.revoked_at = datetime.now(timezone.utc)
        db.add(api_key)
        db.commit()
    return Response(status_code=204)




@router.post("/admin/{merchant_id}/dev-activate")
def admin_dev_activate_merchant(
    merchant_id: str,
    x_admin_api_key: str | None = Header(default=None, alias="X-Admin-API-Key"),
    db: Session = Depends(get_db),
):
    settings = get_settings()

    if settings.environment != "development":
        raise HTTPException(status_code=404, detail={"code": "NOT_FOUND"})

    configured_key = settings.admin_api_key
    if not configured_key:
        raise HTTPException(
            status_code=503,
            detail={"code": "ADMIN_REVIEW_NOT_CONFIGURED"},
        )

    if not x_admin_api_key or not hmac.compare_digest(
        x_admin_api_key, configured_key
    ):
        raise HTTPException(
            status_code=401,
            detail={"code": "ADMIN_UNAUTHORIZED"},
        )

    merchant = db.scalar(
        select(Merchant).where(Merchant.merchant_id == merchant_id)
    )
    if merchant is None:
        raise HTTPException(
            status_code=404,
            detail={"code": "MERCHANT_NOT_FOUND"},
        )

    if merchant.status == "ACTIVE":
        return {
            "merchant_id": merchant.merchant_id,
            "identity_status": merchant.identity_status,
            "status": merchant.status,
        }

    if merchant.status != "PENDING":
        raise HTTPException(
            status_code=409,
            detail={"code": "MERCHANT_STATUS_NOT_ACTIVATABLE"},
        )

    if merchant.identity_status != "DOMAIN_CONTROL_VERIFIED":
        raise HTTPException(
            status_code=409,
            detail={"code": "DOMAIN_CONTROL_NOT_VERIFIED"},
        )

    merchant.status = "ACTIVE"
    db.add(merchant)
    db.commit()
    db.refresh(merchant)

    return {
        "merchant_id": merchant.merchant_id,
        "identity_status": merchant.identity_status,
        "status": merchant.status,
    }
@router.post("/me/status")
def update_merchant_status(
    payload: MerchantStatusUpdate,
    current: Merchant = Depends(require_scope("merchant:manage")),
    db: Session = Depends(get_db),
):
    if payload.status == "ACTIVE" and current.status == "SUSPENDED":
        raise HTTPException(
            status_code=409,
            detail={"code": "MERCHANT_REACTIVATION_REQUIRES_ADMIN"},
        )

    if payload.status == "ACTIVE" and current.identity_status != "VERIFIED":
        raise HTTPException(
            status_code=409,
            detail={"code": "MERCHANT_IDENTITY_UNVERIFIED"},
        )

    current.status = payload.status
    db.add(current)
    db.commit()
    db.refresh(current)
    return {
        "merchant_id": current.merchant_id,
        "status": current.status,
        "identity_status": current.identity_status,
    }


@router.post("/me/identity-challenges", response_model=IdentityChallengeCreated, status_code=201)
def create_identity_challenge(
    current: Merchant = Depends(require_scope("merchant:manage")),
    db: Session = Depends(get_db),
):
    domain = current.merchant_id.removeprefix("dns:")
    challenge, txt_value = create_dns_challenge(db, current.id, domain)
    return IdentityChallengeCreated(
        challenge_id=challenge.id,
        method="DNS_TXT_AND_HTTPS",
        txt_name=challenge.txt_name,
        https_url=f"https://{domain}/.well-known/cloudchainpay-challenge",
        txt_value=txt_value,
        expires_at=challenge.expires_at,
        instructions="Publish the same 64-character challenge value as a DNS TXT record and in the HTTPS challenge document, then submit challenge_value to the verification endpoint.",
    )


@router.post("/me/identity-challenges/{challenge_id}/verify", response_model=IdentityChallengeStatus)
async def verify_identity_challenge(
    challenge_id: uuid.UUID,
    payload: IdentityChallengeVerify,
    current: Merchant = Depends(require_scope("merchant:manage")),
    db: Session = Depends(get_db),
):
    challenge = db.scalar(
        select(MerchantIdentityChallenge).where(
            MerchantIdentityChallenge.id == challenge_id,
            MerchantIdentityChallenge.merchant_pk == current.id,
        )
    )
    if challenge is None:
        raise HTTPException(status_code=404, detail={"code": "IDENTITY_CHALLENGE_NOT_FOUND"})
    if not challenge_value_matches(challenge, payload.challenge_value):
        raise HTTPException(status_code=422, detail={"code": "IDENTITY_CHALLENGE_VALUE_MISMATCH"})
    domain = current.merchant_id.removeprefix("dns:")
    dns_ok = verify_dns_challenge(challenge, payload.challenge_value)
    https_ok = await verify_https_challenge(
        domain, current.merchant_id, str(challenge.id), payload.challenge_value, challenge.expires_at
    )
    now = datetime.now(timezone.utc)
    if dns_ok:
        challenge.dns_verified_at = now
    if https_ok:
        challenge.https_verified_at = now
    if dns_ok and https_ok:
        challenge.status = "VERIFIED"
        challenge.verified_at = now
        current.identity_status = "DOMAIN_CONTROL_VERIFIED"
        db.add(current)
    db.add(challenge)
    db.commit()
    db.refresh(challenge)
    return IdentityChallengeStatus(
        challenge_id=challenge.id,
        status=challenge.status,
        identity_status=current.identity_status,
        merchant_status=current.status,
        dns_verified_at=challenge.dns_verified_at,
        https_verified_at=challenge.https_verified_at,
        verified_at=challenge.verified_at,
        expires_at=challenge.expires_at,
    )


@router.post("/identity/verify")
async def verify_merchant_identity_history(payload: MerchantIdentityVerifyRequest):
    try:
        for record in payload.records:
            IDENTITY_RECORD_VALIDATOR.validate(record)
        history = validate_identity_record_chain(payload.records)
        intent_authorization = None
        if payload.intent is not None:
            intent_authorization = authorize_intent_signature(
                payload.intent, payload.signature, payload.records
            )
    except ValidationError as exc:
        return {
            "status": "REJECTED",
            "reason_code": "IDENTITY_RECORD_SCHEMA_INVALID",
            "message": exc.message,
        }
    except (ValueError, TypeError, KeyError) as exc:
        return {
            "status": "REJECTED",
            "reason_code": "IDENTITY_RECORD_CRYPTOGRAPHIC_OR_HISTORY_INVALID",
            "message": str(exc),
        }
    domain_control_verified = await verify_domain_binding(
        history["merchant_id"], payload.records[-1]["domain_binding"]
    )
    history["domain_control_status"] = (
        "VERIFIED" if domain_control_verified else "INDETERMINATE"
    )
    return {
        "status": "INDETERMINATE",
        "merchant_id": history["merchant_id"],
        "identity_version": history["identity_version"],
        "identity_record_hash": history["identity_record_hash"],
        "expected_registry_event_type": history["expected_registry_event_type"],
        "intent_authorization": intent_authorization,
        "checks": [
            {"check": "identity_record_schema", "status": "PASSED"},
            {"check": "identity_anchor_signature_and_history", "status": "PASSED"},
            {"check": "intent_signer_authorization", "status": "PASSED" if intent_authorization else "NOT_PROVIDED"},
            {
                "check": "domain_control_evidence",
                "status": "PASSED" if domain_control_verified else "NOT_VERIFIED",
                "reason": None if domain_control_verified else "Latest DNS TXT/HTTPS challenge could not be reacquired or has expired.",
            },
            {
                "check": "registry_event_and_finality",
                "status": "NOT_VERIFIED",
                "reason": "No production Registry deployment or finalized event evidence is configured.",
            },
            {
                "check": "identity_anchor_trust_bootstrap",
                "status": "NOT_VERIFIED",
                "reason": "The record's self-declared identity anchor is cryptographically valid but not independently bootstrapped to a trusted identity.",
            },
        ],
        "identity_history": history,
    }
