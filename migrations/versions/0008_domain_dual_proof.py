"""Persist both merchant domain-control proof observations.

Revision ID: 0008_domain_dual_proof
Revises: 0007_verified_domain
"""
from alembic import op
import sqlalchemy as sa

revision = "0008_domain_dual_proof"
down_revision = "0007_verified_domain"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "merchant_identity_challenges",
        sa.Column("dns_verified_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "merchant_identity_challenges",
        sa.Column("https_verified_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("merchant_identity_challenges", "https_verified_at")
    op.drop_column("merchant_identity_challenges", "dns_verified_at")
