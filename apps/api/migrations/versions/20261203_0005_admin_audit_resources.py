"""Add optional resource references to human authentication audit events.

Revision ID: 20261203_0005
Revises: 20261202_0004
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "20261203_0005"
down_revision: Union[str, None] = "20261202_0004"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column("auth_audit_events", sa.Column("resource_type", sa.String(length=40), nullable=True))
    op.add_column("auth_audit_events", sa.Column("resource_id", sa.String(length=128), nullable=True))
    op.create_index("ix_auth_audit_action_time", "auth_audit_events", ["action", "occurred_at"])
    op.create_index("ix_auth_audit_resource", "auth_audit_events", ["resource_type", "resource_id"])


def downgrade() -> None:
    raise RuntimeError("Administration audit migration is forward-only; use a reviewed forward migration.")
