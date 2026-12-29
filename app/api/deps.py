from datetime import datetime, timezone

from fastapi import Depends, Header, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.models.api_key import ApiKey
from app.models.merchant import Merchant
from app.services.api_keys import hash_api_key


def get_current_merchant(
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> Merchant:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail={"code": "API_KEY_REQUIRED", "message": "A Bearer API key is required."},
            headers={"WWW-Authenticate": "Bearer"},
        )
    raw_key = authorization[7:].strip()
    if not raw_key or len(raw_key) > 256:
        raise HTTPException(status_code=401, detail={"code": "INVALID_API_KEY"})
    key_hash = hash_api_key(raw_key)
    api_key = db.scalar(
        select(ApiKey).where(ApiKey.key_hash == key_hash, ApiKey.status == "ACTIVE")
    )
    if api_key is None or api_key.revoked_at is not None:
        raise HTTPException(status_code=401, detail={"code": "INVALID_API_KEY"})
    now = datetime.now(timezone.utc)
    if api_key.expires_at is not None and api_key.expires_at <= now:
        raise HTTPException(status_code=401, detail={"code": "API_KEY_EXPIRED"})
    merchant = db.get(Merchant, api_key.merchant_pk)
    if merchant is None or merchant.status != "ACTIVE":
        raise HTTPException(status_code=403, detail={"code": "MERCHANT_NOT_ACTIVE"})
    api_key.last_used_at = now
    db.add(api_key)
    db.commit()
    return merchant
