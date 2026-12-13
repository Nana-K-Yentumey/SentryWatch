"""switch off replaced per-packet rules

The behaviour detectors replace three per-packet rules that fire on
ordinary traffic: every ping, every SYN and every packet to port 22. This
switches them off in existing databases; new databases get them switched
off from the rule files. They are kept, not deleted, so their history and
alerts stay visible.

Revision ID: c51f0d8e2a96
Revises: a3c9e1f27b40
Create Date: 2026-12-13 12:00:00

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "c51f0d8e2a96"
down_revision: Union[str, Sequence[str], None] = "a3c9e1f27b40"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

REPLACED_RULES = ("ICMP Ping Sweep", "TCP SYN Scan Detection", "SSH Brute Force Attempt")

signatures = sa.table(
    "signatures",
    sa.column("name", sa.String),
    sa.column("enabled", sa.Boolean),
    sa.column("kind", sa.String),
)


def upgrade() -> None:
    """Switch the replaced content rules off."""
    op.execute(
        signatures.update()
        .where(signatures.c.name.in_(REPLACED_RULES), signatures.c.kind == "content")
        .values(enabled=False)
    )


def downgrade() -> None:
    """Switch them back on, as they were before the behaviour detectors."""
    op.execute(
        signatures.update()
        .where(signatures.c.name.in_(REPLACED_RULES), signatures.c.kind == "content")
        .values(enabled=True)
    )
