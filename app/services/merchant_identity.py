import hashlib
import ipaddress
import json
import secrets
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import dns.exception
import dns.resolver
import httpx
from sqlalchemy.orm import Session

from app.models.merchant_identity_challenge import MerchantIdentityChallenge

CHALLENGE_TTL_SECONDS = 900
HTTPS_CHALLENGE_PATH = "/.well-known/cloudchainpay-challenge"


def create_dns_challenge(db: Session, merchant_pk, domain: str):
    now = datetime.now(timezone.utc)
    challenge_value = secrets.token_hex(32)
    txt_name = f"_cloudchainpay-challenge.{domain}"
    db.query(MerchantIdentityChallenge).filter(
        MerchantIdentityChallenge.merchant_pk == merchant_pk,
        MerchantIdentityChallenge.status == "PENDING",
    ).update({"status": "SUPERSEDED"})
    challenge = MerchantIdentityChallenge(
        merchant_pk=merchant_pk,
        token_hash=hashlib.sha256(challenge_value.encode("ascii")).hexdigest(),
        txt_name=txt_name,
        status="PENDING",
        expires_at=now + timedelta(seconds=CHALLENGE_TTL_SECONDS),
    )
    db.add(challenge)
    db.commit()
    db.refresh(challenge)
    return challenge, challenge_value


def lookup_txt_records(txt_name: str) -> list[str]:
    answers = dns.resolver.resolve(txt_name, "TXT", lifetime=3.0)
    return [b"".join(answer.strings).decode("utf-8") for answer in answers]


def challenge_value_matches(challenge: MerchantIdentityChallenge, challenge_value: str) -> bool:
    supplied_hash = hashlib.sha256(challenge_value.encode("ascii")).hexdigest()
    return secrets.compare_digest(supplied_hash, challenge.token_hash)


def verify_dns_challenge(challenge: MerchantIdentityChallenge, challenge_value: str) -> bool:
    if challenge.status != "PENDING" or challenge.expires_at <= datetime.now(timezone.utc):
        return False
    if not challenge_value_matches(challenge, challenge_value):
        return False
    try:
        return challenge_value in lookup_txt_records(challenge.txt_name)
    except dns.exception.DNSException:
        return False


def _resolve_public_addresses(domain: str) -> set[str]:
    addresses = set()
    for record_type in ("A", "AAAA"):
        try:
            answers = dns.resolver.resolve(domain, record_type, lifetime=3.0)
        except dns.exception.DNSException:
            continue
        for answer in answers:
            address = ipaddress.ip_address(answer.to_text())
            if not address.is_global:
                return set()
            addresses.add(str(address))
    return addresses


async def verify_https_challenge(
    domain: str,
    merchant_id: str,
    challenge_id: str,
    challenge_value: str,
    expires_at: datetime,
) -> bool:
    allowed_addresses = _resolve_public_addresses(domain)
    if not allowed_addresses:
        return False
    url = f"https://{domain}{HTTPS_CHALLENGE_PATH}"
    expected = {
        "protocol": "cloudchainpay",
        "protocol_version": "0.1",
        "merchant_id": merchant_id,
        "challenge": challenge_value,
        "challenge_expires_at": expires_at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "registration_context": challenge_id,
    }
    try:
        async with httpx.AsyncClient(
            timeout=5.0, verify=True, follow_redirects=False, trust_env=False
        ) as client:
            async with client.stream("GET", url) as response:
                if response.status_code != 200:
                    return False
                stream = response.extensions.get("network_stream")
                if stream is None:
                    return False
                server_address = stream.get_extra_info("server_addr")
                if not server_address:
                    return False
                peer_ip = ipaddress.ip_address(server_address[0])
                if str(peer_ip) not in allowed_addresses:
                    return False
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    if len(body) + len(chunk) > 16384:
                        return False
                    body.extend(chunk)
                document = json.loads(body.decode("utf-8"))
                return isinstance(document, dict) and all(
                    document.get(key) == value for key, value in expected.items()
                )
    except (httpx.HTTPError, ValueError, TypeError, json.JSONDecodeError, OSError,
            dns.exception.DNSException):
        return False


async def verify_domain_binding(merchant_id: str, binding: dict) -> bool:
    """Reacquire the latest signed record's DNS and HTTPS challenge while it is live."""
    try:
        if not merchant_id.startswith("dns:"):
            return False
        if not {"https", "dns_txt"}.issubset(set(binding["methods"])):
            return False
        domain = merchant_id.removeprefix("dns:")
        challenge_value = binding["challenge_value"]
        expires_at = datetime.strptime(
            binding["expires_at"], "%Y-%m-%dT%H:%M:%SZ"
        ).replace(tzinfo=timezone.utc)
        if expires_at <= datetime.now(timezone.utc):
            return False
        challenge_id = binding["challenge_id"]
        challenge = SimpleNamespace(
            status="PENDING",
            expires_at=expires_at,
            txt_name=f"_cloudchainpay-challenge.{domain}",
            token_hash=hashlib.sha256(challenge_value.encode("ascii")).hexdigest(),
        )
        dns_ok = verify_dns_challenge(challenge, challenge_value)
        if not dns_ok:
            return False
        return await verify_https_challenge(
            domain, merchant_id, challenge_id, challenge_value, expires_at
        )
    except (KeyError, TypeError, ValueError):
        return False
