import base64
import binascii
import re
import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class MerchantCreate(BaseModel):
    display_name: str = Field(min_length=1, max_length=160)
    domain: str = Field(min_length=3, max_length=253)
    signing_key_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._:-]+$")
    signing_public_key: str = Field(description="Base64-encoded 32-byte Ed25519 public key")

    @field_validator("domain")
    @classmethod
    def canonical_domain(cls, value: str) -> str:
        value = value.rstrip(".").lower()
        try:
            value = value.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError("domain must be a valid IDNA hostname") from exc
        if len(value) > 253 or "." not in value:
            raise ValueError("domain must be a fully qualified hostname")
        if re.fullmatch(r"[0-9.]+", value):
            raise ValueError("IP addresses are not valid Merchant IDs")
        labels = value.split(".")
        if any(
            not label
            or len(label) > 63
            or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
            for label in labels
        ):
            raise ValueError("domain is not a canonical DNS hostname")
        return value

    @field_validator("signing_public_key")
    @classmethod
    def valid_ed25519_public_key(cls, value: str) -> str:
        try:
            decoded = base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("signing_public_key must be standard Base64") from exc
        if len(decoded) != 32 or base64.b64encode(decoded).decode("ascii") != value:
            raise ValueError("signing_public_key must encode exactly 32 canonical bytes")
        return value


class MerchantCreated(BaseModel):
    merchant_id: str
    merchant_pk: uuid.UUID
    display_name: str
    status: str
    identity_status: str
    signing_key_id: str
    api_key: str
    api_key_prefix: str
    api_key_scopes: list[str]
    created_at: datetime


class MerchantRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    merchant_id: str
    display_name: str
    status: str
    identity_status: str
    signing_key_id: str
    created_at: datetime


class ApiKeyCreate(BaseModel):
    scopes: list[str] | None = Field(default=None, max_length=16)
    expires_in_seconds: int | None = Field(default=None, ge=60, le=31536000)


class MerchantStatusUpdate(BaseModel):
    status: str = Field(pattern=r"^(ACTIVE|SUSPENDED)$")


class IdentityChallengeCreated(BaseModel):
    challenge_id: uuid.UUID
    method: str
    txt_name: str
    https_url: str
    txt_value: str
    expires_at: datetime
    instructions: str


class IdentityChallengeVerify(BaseModel):
    challenge_value: str = Field(pattern=r"^[0-9a-f]{64}$")


class IdentityChallengeStatus(BaseModel):
    challenge_id: uuid.UUID
    status: str
    identity_status: str
    merchant_status: str
    dns_verified_at: datetime | None
    https_verified_at: datetime | None
    verified_at: datetime | None
    expires_at: datetime


class MerchantIdentityVerifyRequest(BaseModel):
    records: list[dict] = Field(min_length=1, max_length=32)
    intent: dict | None = None
    signature: dict | None = None

    @model_validator(mode="after")
    def validate_intent_signature_pair(self):
        if (self.intent is None) != (self.signature is None):
            raise ValueError("intent and signature must be supplied together")
        return self
