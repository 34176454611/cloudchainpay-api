"""Persist Payment Intent verification attempts.

Revision ID: 0005_verification_attempts
Revises: 0004_verification_status
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0005_verification_attempts"
down_revision = "0004_verification_status"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "payment_verification_attempts",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("payment_intent_pk", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("option_id", sa.String(length=64), nullable=False),
        sa.Column("chain_ref", sa.String(length=64), nullable=False),
        sa.Column("transaction_id", sa.String(length=128), nullable=False),
        sa.Column("event_index", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("reason_code", sa.String(length=64), nullable=True),
        sa.Column("report", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["payment_intent_pk"], ["payment_intents.id"], ondelete="CASCADE"),
    )
    op.create_index(
        "ix_payment_verification_attempts_payment_intent_pk",
        "payment_verification_attempts",
        ["payment_intent_pk"],
    )
    op.create_index(
        "ix_payment_verification_attempts_payment_created",
        "payment_verification_attempts",
        ["payment_intent_pk", "created_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_payment_verification_attempts_payment_created", table_name="payment_verification_attempts")
    op.drop_index("ix_payment_verification_attempts_payment_intent_pk", table_name="payment_verification_attempts")
    op.drop_table("payment_verification_attempts")
