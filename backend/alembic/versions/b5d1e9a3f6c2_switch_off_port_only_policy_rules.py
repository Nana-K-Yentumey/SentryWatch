"""switch off port-only policy rules

The Telnet, FTP, HTTP Basic Auth, SMB, RDP and DNS rules only check a
destination port or the presence of a header. They report a protocol being
used, not an attack, and fire on every scan probe that touches the port.
They become opt-in policy checks: switched off, but kept so they can be
switched on where a policy needs them (see docs/DETECTIONS.md).

Revision ID: b5d1e9a3f6c2
Revises: a8e4c2f5b713
Create Date: 2026-12-13 15:30:00

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "b5d1e9a3f6c2"
down_revision: Union[str, Sequence[str], None] = "a8e4c2f5b713"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

POLICY_RULES = (
    "Telnet Access Attempt",
    "FTP Login Attempt",
    "HTTP Basic Auth Detection",
    "SMB Connection Attempt",
    "RDP Connection Attempt",
    "DNS Zone Transfer",
)

signatures = sa.table(
    "signatures",
    sa.column("name", sa.String),
    sa.column("kind", sa.String),
    sa.column("enabled", sa.Boolean),
)


def upgrade() -> None:
    """Switch the policy rules off."""
    op.execute(
        signatures.update()
        .where(signatures.c.name.in_(POLICY_RULES), signatures.c.kind == "content")
        .values(enabled=False)
    )


def downgrade() -> None:
    """Switch them back on."""
    op.execute(
        signatures.update()
        .where(signatures.c.name.in_(POLICY_RULES), signatures.c.kind == "content")
        .values(enabled=True)
    )
