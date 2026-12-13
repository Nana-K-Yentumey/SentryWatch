"""update built-in web rules to decoded, structure-based matching

Switches the four built-in web-attack rules to check decoded HTTP requests
and match attack structure instead of keywords (see docs/DETECTIONS.md,
"Content Rules"). A rule is only updated if its pattern is still exactly
the original default, so rules someone has edited are left alone.

Revision ID: a8e4c2f5b713
Revises: f3b8d6a1c925
Create Date: 2026-12-13 15:00:00

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "a8e4c2f5b713"
down_revision: Union[str, Sequence[str], None] = "f3b8d6a1c925"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

# name: (original default pattern, new pattern)
PATTERNS = {
    'SQL Injection Attempt': (
        "(\\bSELECT\\b.*\\bFROM\\b|\\bUNION\\b.*\\bSELECT\\b|\\bINSERT\\b.*\\bINTO\\b|\\bDROP\\b.*\\bTABLE\\b|\\bDELETE\\b.*\\bFROM\\b|'\\s*(OR|AND)\\s*'?\\d*'?\\s*=)",
        '(?:[\'"]\\s*(?:or|and)\\s+[\'"]?\\w+[\'"]?\\s*(?:=|like)\\s*[\'"]?\\w+)|(?:\\bunion\\s+(?:all\\s+)?select\\b)|(?:;\\s*(?:drop|delete|insert|update|alter|create|exec)\\s)|(?:[\'"]\\s*(?:--|#))|(?:\\b(?:sleep|benchmark|pg_sleep)\\s*\\(|\\bwaitfor\\s+delay\\b)|(?:\\b(?:and|or)\\s+\\d+\\s*=\\s*\\d+)',
    ),
    'XSS Attempt Detection': (
        '(<script[^>]*>|javascript:|on\\w+\\s*=)',
        '<\\s*script\\b|<[^>]*\\son[a-z]+\\s*=|javascript\\s*:',
    ),
    'Directory Traversal Attempt': (
        '(\\.\\./|\\.\\.\\\\ |%2e%2e%2f|%2e%2e/|\\.\\.%2f|%2e%2e%5c)',
        '\\.\\.[/\\\\]|/etc/(?:passwd|shadow)\\b|\\bwin\\.ini\\b',
    ),
    'Shell Command Injection': (
        '(;\\s*(cat|ls|id|whoami|pwd|uname)|\\|\\s*(cat|ls|id|whoami)|`[^`]+`|\\$\\([^)]+\\))',
        '(?:[;|&\\n`]|\\$\\()\\s*(?:\\$\\{ifs\\}\\s*)?(?:cat|id|whoami|uname|wget|curl|nc|ncat|bash|sh|python|perl)\\b(?!\\s*=)|\\$\\{ifs\\}|/dev/tcp/',
    ),
}

signatures = sa.table(
    "signatures",
    sa.column("name", sa.String),
    sa.column("kind", sa.String),
    sa.column("pattern", sa.Text),
    sa.column("applies_to", sa.String),
)


def upgrade() -> None:
    """Update unedited built-in web rules."""
    for name, (original, updated) in PATTERNS.items():
        op.execute(
            signatures.update()
            .where(
                signatures.c.name == name,
                signatures.c.kind == "content",
                signatures.c.pattern == original,
            )
            .values(pattern=updated, applies_to="http_request")
        )


def downgrade() -> None:
    """Restore the original patterns on rules this migration updated."""
    for name, (original, updated) in PATTERNS.items():
        op.execute(
            signatures.update()
            .where(signatures.c.name == name, signatures.c.pattern == updated)
            .values(pattern=original, applies_to=None)
        )
