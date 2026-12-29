"""Create initial merchant and API key tables.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-29
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "merchants",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("merchant_id", sa.String(length=257), nullable=False),
        sa.Column("display_name", sa.String(length=160), nullable=False),
        sa.Column("signing_key_id", sa.String(length=128), nullable=False),
        sa.Column("signing_public_key", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("identity_status", sa.String(length=24), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.UniqueConstraint("merchant_id", name="uq_merchants_merchant_id"),
    )
    op.create_index("ix_merchants_merchant_id", "merchants", ["merchant_id"], unique=True)
    op.create_table(
        "merchant_api_keys",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("merchant_pk", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("key_prefix", sa.String(length=24), nullable=False),
        sa.Column("key_hash", sa.String(length=64), nullable=False),
        sa.Column("scopes", sa.JSON(), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now()),
        sa.ForeignKeyConstraint(["merchant_pk"], ["merchants.id"], ondelete="CASCADE"),
        sa.UniqueConstraint("key_hash", name="uq_merchant_api_keys_key_hash"),
    )
    op.create_index("ix_merchant_api_keys_merchant_pk", "merchant_api_keys", ["merchant_pk"])
    op.create_index("ix_merchant_api_keys_key_prefix", "merchant_api_keys", ["key_prefix"])


def downgrade() -> None:
    op.drop_index("ix_merchant_api_keys_key_prefix", table_name="merchant_api_keys")
    op.drop_index("ix_merchant_api_keys_merchant_pk", table_name="merchant_api_keys")
    op.drop_table("merchant_api_keys")
    op.drop_index("ix_merchants_merchant_id", table_name="merchants")
    op.drop_table("merchants")
