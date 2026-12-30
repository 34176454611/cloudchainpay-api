from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ReceiptCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    option_id: str = Field(min_length=1, max_length=128)
    transaction_id: str = Field(min_length=1, max_length=128)
    event_index: int = Field(ge=0)


class ReceiptVerifyRequest(BaseModel):
    receipt: dict[str, Any]


class ReceiptCreated(BaseModel):
    receipt_id: str
    payment_id: str
    revision: int
    verification_status: str
    created_at: str
