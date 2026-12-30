from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class PaymentIntentEnvelope(BaseModel):
    model_config = ConfigDict(extra="forbid")

    intent: dict[str, Any]
    signature: dict[str, Any]


class PaymentIntentCreated(BaseModel):
    payment_id: str
    intent_hash: str
    status: str
    verification_status: str
    created_at: str


class PaymentIntentRead(BaseModel):
    payment_id: str
    merchant_id: str
    order_reference: str
    intent_hash: str
    status: str
    verification_status: str
    issued_at: str
    expires_at: str
    envelope: dict


class PaymentVerificationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    option_id: str = Field(min_length=1, max_length=128)
    transaction_id: str = Field(min_length=1, max_length=128)
    event_index: int = Field(ge=0)
