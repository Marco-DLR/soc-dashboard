"""Add durable Wazuh sync checkpoints and execution history.

Revision ID: 20261202_0003
Revises: 20261202_0002
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "20261202_0003"
down_revision: Union[str, None] = "20261202_0002"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "wazuh_sync_state",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("source", sa.String(40), nullable=False),
        sa.Column("index_pattern", sa.String(120), nullable=False),
        sa.Column("watermark", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_success_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("last_error_code", sa.String(50), nullable=True),
        sa.Column("events_processed", sa.Integer(), nullable=False),
        sa.Column("events_inserted", sa.Integer(), nullable=False),
        sa.Column("events_reprocessed", sa.Integer(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("source", "index_pattern", name="uq_wazuh_sync_source_pattern"),
    )
    op.create_table(
        "wazuh_sync_runs",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("source", sa.String(40), nullable=False),
        sa.Column("index_pattern", sa.String(120), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("window_from", sa.DateTime(timezone=True), nullable=False),
        sa.Column("window_to", sa.DateTime(timezone=True), nullable=False),
        sa.Column("events_processed", sa.Integer(), nullable=False),
        sa.Column("events_inserted", sa.Integer(), nullable=False),
        sa.Column("events_reprocessed", sa.Integer(), nullable=False),
        sa.Column("error_code", sa.String(50), nullable=True),
        sa.PrimaryKeyConstraint("id"),
    )


def downgrade() -> None:
    raise RuntimeError("Wazuh sync migration is forward-only; use a reviewed forward migration.")
