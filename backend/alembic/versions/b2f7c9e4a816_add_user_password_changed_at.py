"""add users.password_changed_at

Tokens issued before a user's last password change are refused, so a
password change ends every existing session. Existing users have none
recorded, so their current tokens stay valid until they next change it.

Revision ID: b2f7c9e4a816
Revises: e9c3a7f1b258
Create Date: 2026-12-15 15:00:00

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "b2f7c9e4a816"
down_revision: Union[str, Sequence[str], None] = "e9c3a7f1b258"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    with op.batch_alter_table("users") as batch:
        batch.add_column(sa.Column("password_changed_at", sa.DateTime(), nullable=True))


def downgrade() -> None:
    """Downgrade schema."""
    with op.batch_alter_table("users") as batch:
        batch.drop_column("password_changed_at")
