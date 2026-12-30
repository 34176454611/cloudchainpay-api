import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import DateTime, Index, String, func, text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.session import Base

if TYPE_CHECKING:
    from app.models.api_key import ApiKey


class Merchant(Base):
    __tablename__ = "merchants"
    __table_args__ = (
        Index("uq_merchants_verified_merchant_id", "merchant_id", unique=True,
              postgresql_where=text("identity_status = 'VERIFIED'")),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    merchant_id: Mapped[str] = mapped_column(String(257), nullable=False, index=True)
    display_name: Mapped[str] = mapped_column(String(160), nullable=False)
    signing_key_id: Mapped[str] = mapped_column(String(128), nullable=False)
    signing_public_key: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="PENDING")
    identity_status: Mapped[str] = mapped_column(String(24), nullable=False, default="UNVERIFIED")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    api_keys: Mapped[list["ApiKey"]] = relationship(
        back_populates="merchant", cascade="all, delete-orphan"
    )
