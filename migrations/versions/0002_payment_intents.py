"""Add protocol v0.1 payment intent persistence.

Revision ID: 0002_payment_intents
Revises: 0001_initial_schema
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0002_payment_intents"
down_revision = "0001_initial_schema"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "payment_intents",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("merchant_pk", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("payment_id", sa.String(length=69), nullable=False),
        sa.Column("order_reference", sa.String(length=256), nullable=False),
        sa.Column("intent_hash", sa.String(length=64), nullable=False),
        sa.Column("envelope", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["merchant_pk"], ["merchants.id"], ondelete="RESTRICT"),
        sa.UniqueConstraint("payment_id", name="uq_payment_intents_payment_id"),
    )
    op.create_index("ix_payment_intents_payment_id", "payment_intents", ["payment_id"], unique=True)
    op.create_index(
        "ix_payment_intents_merchant_order",
        "payment_intents",
        ["merchant_pk", "order_reference"],
    )


def downgrade() -> None:
    op.drop_index("ix_payment_intents_merchant_order", table_name="payment_intents")
    op.drop_index("ix_payment_intents_payment_id", table_name="payment_intents")
    op.drop_table("payment_intents")
