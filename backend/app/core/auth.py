from datetime import datetime, timedelta, timezone
from functools import lru_cache
from typing import Optional

import jwt as pyjwt
from pwdlib import PasswordHash
from pwdlib.hashers.argon2 import Argon2Hasher

from app.core.config import settings

password_hash = PasswordHash([Argon2Hasher()])

# For every way of setting a password: the API, the CLI and the first admin.
MIN_PASSWORD_LENGTH = 12


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return password_hash.verify(plain_password, hashed_password)


def spend_password_check_time(plain_password: str) -> None:
    """
    Take as long as checking a password, for a username that doesn't exist.

    Without this, a login for an unknown username would answer faster than
    one with a wrong password, which tells an attacker which usernames exist.
    """
    password_hash.verify(plain_password, _dummy_hash())


@lru_cache(maxsize=1)
def _dummy_hash() -> str:
    return password_hash.hash("not a real account's password")


def hash_password(password: str) -> str:
    return password_hash.hash(password)


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + (
        expires_delta or timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    to_encode.update({"exp": expire})
    return pyjwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def decode_access_token(token: str) -> Optional[dict]:
    try:
        payload = pyjwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
        return payload
    except pyjwt.PyJWTError:
        return None
