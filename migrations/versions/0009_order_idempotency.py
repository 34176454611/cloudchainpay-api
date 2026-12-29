"""Enforce merchant order-reference idempotency.

Revision ID: 0009_order_idempotency
Revises: 0008_domain_dual_proof
"""
from alembic import op

revision = "0009_order_idempotency"
down_revision = "0008_domain_dual_proof"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_index("ix_payment_intents_merchant_order", table_name="payment_intents")
    op.create_index(
        "uq_payment_intents_merchant_order",
        "payment_intents",
        ["merchant_pk", "order_reference"],
        unique=True,
    )


def downgrade() -> None:
    op.drop_index("uq_payment_intents_merchant_order", table_name="payment_intents")
    op.create_index(
        "ix_payment_intents_merchant_order",
        "payment_intents",
        ["merchant_pk", "order_reference"],
    )
