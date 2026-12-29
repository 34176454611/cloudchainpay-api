from datetime import datetime, timezone
from typing import Callable

from fastapi import Depends, Header, HTTPException
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.models.api_key import ApiKey
from app.models.merchant import Merchant
from app.services.api_keys import hash_api_key


def get_current_api_key(
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> ApiKey:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail={"code": "API_KEY_REQUIRED", "message": "A Bearer API key is required."},
            headers={"WWW-Authenticate": "Bearer"},
        )
    raw_key = authorization[7:].strip()
    if not raw_key or len(raw_key) > 256:
        raise HTTPException(status_code=401, detail={"code": "INVALID_API_KEY"})
    api_key = db.query(ApiKey).filter_by(key_hash=hash_api_key(raw_key), status="ACTIVE").one_or_none()
    if api_key is None or api_key.revoked_at is not None:
        raise HTTPException(status_code=401, detail={"code": "INVALID_API_KEY"})
    now = datetime.now(timezone.utc)
    if api_key.expires_at is not None and api_key.expires_at <= now:
        raise HTTPException(status_code=401, detail={"code": "API_KEY_EXPIRED"})
    merchant = db.get(Merchant, api_key.merchant_pk)
    if merchant is None:
        raise HTTPException(status_code=403, detail={"code": "MERCHANT_NOT_ACTIVE"})
    api_key.last_used_at = now
    db.add(api_key)
    db.commit()
    return api_key


def get_current_merchant(
    api_key: ApiKey = Depends(get_current_api_key),
    db: Session = Depends(get_db),
) -> Merchant:
    merchant = db.get(Merchant, api_key.merchant_pk)
    if merchant is None or merchant.status != "ACTIVE":
        raise HTTPException(status_code=403, detail={"code": "MERCHANT_NOT_ACTIVE"})
    return merchant


def require_scope(scope: str) -> Callable:
    def dependency(
        api_key: ApiKey = Depends(get_current_api_key),
        db: Session = Depends(get_db),
    ) -> Merchant:
        if scope not in api_key.scopes:
            raise HTTPException(status_code=403, detail={"code": "INSUFFICIENT_API_KEY_SCOPE"})
        merchant = db.get(Merchant, api_key.merchant_pk)
        if merchant is None or (merchant.status != "ACTIVE" and scope != "merchant:manage"):
            raise HTTPException(status_code=403, detail={"code": "MERCHANT_NOT_ACTIVE"})
        return merchant

    return dependency
