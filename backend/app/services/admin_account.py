"""
The first admin account, and setting passwords from the command line.

SentryWatch used to seed every new database with admin / admin123. Now the
first admin gets ADMIN_PASSWORD, or a random password shown once, and a
database that still has the old password is refused (see init_db).
"""

import secrets
from typing import Optional

from sqlalchemy.orm import Session

from app.core.auth import MIN_PASSWORD_LENGTH, hash_password, password_changed_now, verify_password
from app.models.user import User

ADMIN_USERNAME = "admin"
OLD_DEFAULT_PASSWORD = "admin123"


def create_first_admin(db: Session, password: Optional[str] = None) -> Optional[str]:
    """
    Create the admin account if the database has no users yet.

    Args:
        db: Database session; the caller commits
        password: Password to give it; a random one is made if None

    Returns:
        str: The generated password, to show once; None if the account
        already existed or the password was given

    Raises:
        ValueError: If the given password is shorter than MIN_PASSWORD_LENGTH
    """
    if db.query(User).first() is not None:
        return None
    if password is not None:
        _check_length(password)
    generated = secrets.token_urlsafe(16) if password is None else None
    db.add(
        User(
            username=ADMIN_USERNAME,
            hashed_password=hash_password(password or generated),
            is_active=True,
        )
    )
    db.flush()
    return generated


def has_old_default_password(db: Session) -> bool:
    """Whether the admin account still has the password once seeded by default."""
    admin = db.query(User).filter(User.username == ADMIN_USERNAME).first()
    return admin is not None and verify_password(OLD_DEFAULT_PASSWORD, str(admin.hashed_password))


def set_password(db: Session, username: str, password: str) -> None:
    """
    Give a user a new password.

    Args:
        db: Database session; the caller commits
        username: Whose password to set
        password: The new password

    Raises:
        LookupError: If there is no such user
        ValueError: If the password is too short
    """
    _check_length(password)
    user = db.query(User).filter(User.username == username).first()
    if user is None:
        raise LookupError(f"no user named {username!r}")
    user.hashed_password = hash_password(password)  # type: ignore[assignment]
    user.password_changed_at = password_changed_now()  # type: ignore[assignment]


def _check_length(password: str) -> None:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"the password must be at least {MIN_PASSWORD_LENGTH} characters")
