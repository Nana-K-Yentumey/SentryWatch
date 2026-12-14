"""add blocked_ips.expires_at

Automatic blocks expire; manual blocks don't. Existing blocks keep no
expiry, as they were made before blocks could expire.

Revision ID: e9c3a7f1b258
Revises: d2b6f8c1a473
Create Date: 2026-12-14 13:00:00

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "e9c3a7f1b258"
down_revision: Union[str, Sequence[str], None] = "d2b6f8c1a473"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    with op.batch_alter_table("blocked_ips") as batch:
        batch.add_column(sa.Column("expires_at", sa.DateTime(), nullable=True))
        batch.create_index(batch.f("ix_blocked_ips_expires_at"), ["expires_at"], unique=False)


def downgrade() -> None:
    """Downgrade schema."""
    with op.batch_alter_table("blocked_ips") as batch:
        batch.drop_index(batch.f("ix_blocked_ips_expires_at"))
        batch.drop_column("expires_at")
