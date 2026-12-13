"""add behaviour detector fields

Adds what behaviour detectors need: a kind and parameters on signatures,
and the detector kind, ATT&CK IDs and evidence on alerts.

Revision ID: a3c9e1f27b40
Revises: d4f241f6214c
Create Date: 2026-12-13 10:00:00

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "a3c9e1f27b40"
down_revision: Union[str, Sequence[str], None] = "d4f241f6214c"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

def upgrade() -> None:
    """Upgrade schema."""
    with op.batch_alter_table("signatures") as batch:
        batch.add_column(
            sa.Column("kind", sa.String(length=20), server_default="content", nullable=False)
        )
        batch.add_column(sa.Column("params", sa.JSON(), nullable=True))
        batch.create_index(batch.f("ix_signatures_kind"), ["kind"], unique=False)

    with op.batch_alter_table("alerts") as batch:
        batch.add_column(
            sa.Column(
                "detector_kind", sa.String(length=20), server_default="content", nullable=False
            )
        )
        batch.add_column(sa.Column("attck_ids", sa.JSON(), nullable=True))
        batch.add_column(sa.Column("evidence", sa.JSON(), nullable=True))


def downgrade() -> None:
    """Downgrade schema."""
    with op.batch_alter_table("alerts") as batch:
        batch.drop_column("evidence")
        batch.drop_column("attck_ids")
        batch.drop_column("detector_kind")

    with op.batch_alter_table("signatures") as batch:
        batch.drop_index(batch.f("ix_signatures_kind"))
        batch.drop_column("params")
        batch.drop_column("kind")
