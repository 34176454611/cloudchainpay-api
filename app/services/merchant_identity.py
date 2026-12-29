import hashlib
import secrets
from datetime import datetime, timedelta, timezone

import dns.resolver
from sqlalchemy.orm import Session

from app.models.merchant_identity_challenge import MerchantIdentityChallenge

CHALLENGE_TTL_SECONDS = 900
TXT_PREFIX = "cloudchainpay-verification="


def create_dns_challenge(db: Session, merchant_pk, domain: str):
    now = datetime.now(timezone.utc)
    token = secrets.token_urlsafe(32)
    txt_name = f"_cloudchainpay-verification.{domain}"
    db.query(MerchantIdentityChallenge).filter(
        MerchantIdentityChallenge.merchant_pk == merchant_pk,
        MerchantIdentityChallenge.status == "PENDING",
    ).update({"status": "SUPERSEDED"})
    challenge = MerchantIdentityChallenge(
        merchant_pk=merchant_pk,
        token_hash=hashlib.sha256(token.encode("ascii")).hexdigest(),
        txt_name=txt_name,
        status="PENDING",
        expires_at=now + timedelta(seconds=CHALLENGE_TTL_SECONDS),
    )
    db.add(challenge)
    db.commit()
    db.refresh(challenge)
    return challenge, TXT_PREFIX + token


def lookup_txt_records(txt_name: str) -> list[str]:
    answers = dns.resolver.resolve(txt_name, "TXT", lifetime=3.0)
    return [b"".join(answer.strings).decode("utf-8") for answer in answers]


def verify_dns_challenge(db: Session, challenge: MerchantIdentityChallenge) -> bool:
    now = datetime.now(timezone.utc)
    if challenge.status != "PENDING" or challenge.expires_at <= now:
        return False
    try:
        records = lookup_txt_records(challenge.txt_name)
    except (
        dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers,
        dns.exception.Timeout, OSError, UnicodeDecodeError,
    ):
        return False
    for record in records:
        if not record.startswith(TXT_PREFIX):
            continue
        supplied = record[len(TXT_PREFIX):]
        supplied_hash = hashlib.sha256(supplied.encode("ascii", errors="ignore")).hexdigest()
        if secrets.compare_digest(supplied_hash, challenge.token_hash):
            challenge.status = "VERIFIED"
            challenge.verified_at = now
            db.add(challenge)
            db.commit()
            return True
    return False
