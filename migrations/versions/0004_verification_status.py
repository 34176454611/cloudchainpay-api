"""Persist latest Payment Intent verification result.

Revision ID: 0004_verification_status
Revises: 0003_receipts
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0004_verification_status"
down_revision = "0003_receipts"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "payment_intents",
        sa.Column(
            "verification_status",
            sa.String(length=24),
            server_default="NOT_CHECKED",
            nullable=False,
        ),
    )
    op.add_column(
        "payment_intents",
        sa.Column(
            "last_verification_report",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=True,
        ),
    )


def downgrade() -> None:
    op.drop_column("payment_intents", "last_verification_report")
    op.drop_column("payment_intents", "verification_status")
