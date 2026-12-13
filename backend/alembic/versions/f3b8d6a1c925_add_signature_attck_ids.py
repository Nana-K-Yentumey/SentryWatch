"""add signature attck_ids

Lets content rules declare the MITRE ATT&CK techniques they look for, and
fills them in for the built-in rules that have one, unless already set.

Revision ID: f3b8d6a1c925
Revises: e7a2b9c4d1f3
Create Date: 2026-12-13 14:30:00

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "f3b8d6a1c925"
down_revision: Union[str, Sequence[str], None] = "e7a2b9c4d1f3"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

BUILT_IN_TECHNIQUES = {
    "SQL Injection Attempt": ["T1190"],
    "XSS Attempt Detection": ["T1190"],
    "Directory Traversal Attempt": ["T1190"],
    "Shell Command Injection": ["T1190", "T1059.004"],
    "Reverse Shell Detection": ["T1059.004"],
    "Nmap Service Detection": ["T1046"],
}


def upgrade() -> None:
    """Upgrade schema and fill in the built-in rules' techniques."""
    with op.batch_alter_table("signatures") as batch:
        batch.add_column(sa.Column("attck_ids", sa.JSON(), nullable=True))

    signatures = sa.table(
        "signatures",
        sa.column("name", sa.String),
        sa.column("kind", sa.String),
        sa.column("attck_ids", sa.JSON),
    )
    for name, ids in BUILT_IN_TECHNIQUES.items():
        op.execute(
            signatures.update()
            .where(
                signatures.c.name == name,
                signatures.c.kind == "content",
                signatures.c.attck_ids.is_(None),
            )
            .values(attck_ids=ids)
        )


def downgrade() -> None:
    """Downgrade schema."""
    with op.batch_alter_table("signatures") as batch:
        batch.drop_column("attck_ids")
