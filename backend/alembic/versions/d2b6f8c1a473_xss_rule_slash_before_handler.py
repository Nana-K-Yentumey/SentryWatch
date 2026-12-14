"""let the built-in XSS rule see event handlers after a slash

Browsers accept a slash between a tag's name and its attributes
("<svg/onload=...>"). The rule required whitespace there and missed it.
Only updated where the rule still has its exact previous pattern.

Revision ID: d2b6f8c1a473
Revises: c7f2a4e8d091
Create Date: 2026-12-14 11:00:00

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "d2b6f8c1a473"
down_revision: Union[str, Sequence[str], None] = "c7f2a4e8d091"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

RULE = "XSS Attempt Detection"
PREVIOUS = '<\\s*script\\b|<[^>]*\\son[a-z]+\\s*=|javascript\\s*:'
UPDATED = '<\\s*script\\b|<[^>]*[\\s/]on[a-z]+\\s*=|javascript\\s*:'

signatures = sa.table(
    "signatures",
    sa.column("name", sa.String),
    sa.column("kind", sa.String),
    sa.column("pattern", sa.Text),
)


def upgrade() -> None:
    """Update an unedited rule."""
    op.execute(
        signatures.update()
        .where(
            signatures.c.name == RULE,
            signatures.c.kind == "content",
            signatures.c.pattern == PREVIOUS,
        )
        .values(pattern=UPDATED)
    )


def downgrade() -> None:
    """Restore the previous pattern."""
    op.execute(
        signatures.update()
        .where(signatures.c.name == RULE, signatures.c.pattern == UPDATED)
        .values(pattern=PREVIOUS)
    )
