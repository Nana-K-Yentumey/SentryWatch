"""update the built-in SQL injection rule to its second revision

Adds the structures planned in docs/DETECTIONS.md ("SQL injection, second
revision"): subqueries in conditions, CASE WHEN, numeric BETWEEN, ORDER BY
probing, error-based functions, and a quote and bracket closed before
AND/OR. Only updated where the rule still has the first revision's exact
pattern, so a rule someone has edited is left alone.

Revision ID: c7f2a4e8d091
Revises: b5d1e9a3f6c2
Create Date: 2026-12-14 10:00:00

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "c7f2a4e8d091"
down_revision: Union[str, Sequence[str], None] = "b5d1e9a3f6c2"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

RULE = "SQL Injection Attempt"
FIRST_REVISION = '(?:[\'"]\\s*(?:or|and)\\s+[\'"]?\\w+[\'"]?\\s*(?:=|like)\\s*[\'"]?\\w+)|(?:\\bunion\\s+(?:all\\s+)?select\\b)|(?:;\\s*(?:drop|delete|insert|update|alter|create|exec)\\s)|(?:[\'"]\\s*(?:--|#))|(?:\\b(?:sleep|benchmark|pg_sleep)\\s*\\(|\\bwaitfor\\s+delay\\b)|(?:\\b(?:and|or)\\s+\\d+\\s*=\\s*\\d+)'
SECOND_REVISION = '(?:[\'"]\\s*(?:or|and)\\s+[\'"]?\\w+[\'"]?\\s*(?:=|like)\\s*[\'"]?\\w+)|(?:\\bunion\\s+(?:all\\s+)?select\\b)|(?:;\\s*(?:drop|delete|insert|update|alter|create|exec)\\s)|(?:[\'"]\\s*(?:--|#))|(?:\\b(?:sleep|benchmark|pg_sleep)\\s*\\(|\\bwaitfor\\s+delay\\b)|(?:\\b(?:and|or)\\s+\\(*\\s*\\d+\\s*=\\s*\\d+)|(?:(?:\\b(?:and|or|r?like|regexp|in)\\b|[=,]|\\|\\|)\\s*\\(+\\s*select\\b)|(?:\\bcase\\s+when\\s*\\(?\\s*\\w+\\s*(?:=|<|>|\\s+between\\b))|(?:\\b(?:and|or)\\s+\\(*\\s*\\d+\\s+between\\s+\\d+\\s+and\\s+\\d+)|(?:\\border\\s+by\\s+\\d+\\s*(?:--|#))|(?:(?:extractvalue|updatexml|xmltype)\\s*\\(|\\bctxsys\\.drithsx\\b)|(?:[\'"]\\s*\\)+\\s*(?:and|or)\\s+\\(*\\s*[\'"\\d])'

signatures = sa.table(
    "signatures",
    sa.column("name", sa.String),
    sa.column("kind", sa.String),
    sa.column("pattern", sa.Text),
)


def upgrade() -> None:
    """Move an unedited rule to the second revision."""
    op.execute(
        signatures.update()
        .where(
            signatures.c.name == RULE,
            signatures.c.kind == "content",
            signatures.c.pattern == FIRST_REVISION,
        )
        .values(pattern=SECOND_REVISION)
    )


def downgrade() -> None:
    """Move it back to the first revision."""
    op.execute(
        signatures.update()
        .where(signatures.c.name == RULE, signatures.c.pattern == SECOND_REVISION)
        .values(pattern=FIRST_REVISION)
    )
