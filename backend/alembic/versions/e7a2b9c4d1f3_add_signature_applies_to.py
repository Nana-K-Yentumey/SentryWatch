"""add signature applies_to

Lets a content rule say it only checks HTTP requests, which are URL-decoded
before matching.

Revision ID: e7a2b9c4d1f3
Revises: c51f0d8e2a96
Create Date: 2026-12-13 14:00:00

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "e7a2b9c4d1f3"
down_revision: Union[str, Sequence[str], None] = "c51f0d8e2a96"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    with op.batch_alter_table("signatures") as batch:
        batch.add_column(sa.Column("applies_to", sa.String(length=20), nullable=True))


def downgrade() -> None:
    """Downgrade schema."""
    with op.batch_alter_table("signatures") as batch:
        batch.drop_column("applies_to")
