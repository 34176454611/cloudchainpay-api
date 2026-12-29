"""Allow pending merchant registrations without domain squatting.

Revision ID: 0007_verified_merchant_domain_unique
Revises: 0006_merchant_identity_challenges
"""
from alembic import op
import sqlalchemy as sa

revision = "0007_verified_merchant_domain_unique"
down_revision = "0006_merchant_identity_challenges"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_index("ix_merchants_merchant_id", table_name="merchants")
    op.create_index("ix_merchants_merchant_id", "merchants", ["merchant_id"], unique=False)
    op.create_index(
        "uq_merchants_verified_merchant_id",
        "merchants",
        ["merchant_id"],
        unique=True,
        postgresql_where=sa.text("identity_status = 'VERIFIED'"),
    )


def downgrade() -> None:
    op.drop_index("uq_merchants_verified_merchant_id", table_name="merchants")
    op.drop_index("ix_merchants_merchant_id", table_name="merchants")
    op.create_index("ix_merchants_merchant_id", "merchants", ["merchant_id"], unique=True)
