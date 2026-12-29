"""Add merchant DNS identity challenges.

Revision ID: 0006_merchant_identity_challenges
Revises: 0005_verification_attempts
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0006_merchant_identity_challenges"
down_revision = "0005_verification_attempts"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "merchant_identity_challenges",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("merchant_pk", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("txt_name", sa.String(length=260), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["merchant_pk"], ["merchants.id"], ondelete="CASCADE"),
    )
    op.create_index(
        "ix_merchant_identity_challenges_merchant_pk",
        "merchant_identity_challenges",
        ["merchant_pk"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_merchant_identity_challenges_merchant_pk",
        table_name="merchant_identity_challenges",
    )
    op.drop_table("merchant_identity_challenges")
