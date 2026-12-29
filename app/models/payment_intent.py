import uuid
from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Index, String, func
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.session import Base


class PaymentIntent(Base):
    __tablename__ = "payment_intents"
    __table_args__ = (
        Index("uq_payment_intents_merchant_order", "merchant_pk", "order_reference", unique=True),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    merchant_pk: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("merchants.id", ondelete="RESTRICT"), nullable=False
    )
    payment_id: Mapped[str] = mapped_column(String(69), unique=True, nullable=False, index=True)
    order_reference: Mapped[str] = mapped_column(String(256), nullable=False)
    intent_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    envelope: Mapped[dict] = mapped_column(JSONB, nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="CREATED")
    verification_status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="NOT_CHECKED", server_default="NOT_CHECKED"
    )
    last_verification_report: Mapped[dict | None] = mapped_column(JSONB, nullable=True)
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
