"""Add portable preliminary payment receipts.

Revision ID: 0003_receipts
Revises: 0002_payment_intents
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0003_receipts"
down_revision = "0002_payment_intents"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "receipts",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("payment_intent_pk", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("verification_status", sa.String(length=24), nullable=False),
        sa.Column("receipt_document", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["payment_intent_pk"], ["payment_intents.id"], ondelete="RESTRICT"),
        sa.UniqueConstraint("payment_intent_pk", "revision", name="uq_receipts_payment_revision"),
    )
    op.create_index("ix_receipts_payment_intent_pk", "receipts", ["payment_intent_pk"])


def downgrade() -> None:
    op.drop_index("ix_receipts_payment_intent_pk", table_name="receipts")
    op.drop_table("receipts")
