from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.api.auth_deps import get_current_user
from app.api.deps import get_database
from app.core.auth import (
    create_access_token,
    hash_password,
    password_changed_now,
    spend_password_check_time,
    verify_password,
)
from app.core.logging import ids_logger
from app.core.login_throttle import LoginThrottle
from app.models.user import User
from app.schemas.user import LoginRequest, PasswordChange, Token, UserCreate, UserResponse

router = APIRouter()

_login_throttle = LoginThrottle()


def get_login_throttle() -> LoginThrottle:
    """The API's login throttle; a dependency, so tests can give a fresh one."""
    return _login_throttle


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user",
    description=(
        "Create a new user account. Requires an existing authenticated user "
        "(SentryWatch is single-admin/provisioned-access, not public sign-up)."
    ),
)
def register(
    user_data: UserCreate,
    db: Session = Depends(get_database),
    _current_user: User = Depends(get_current_user),
):
    existing = db.query(User).filter(User.username == user_data.username).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username already taken",
        )

    user = User(
        username=user_data.username,
        hashed_password=hash_password(user_data.password),
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    ids_logger.info(f"User registered: {user.username}")
    return user


@router.post(
    "/login",
    response_model=Token,
    summary="Login",
    description=(
        "Authenticate and get a JWT access token. After repeated failures from one "
        "address, further attempts are refused with 429 until the window passes."
    ),
)
def login(
    user_data: LoginRequest,
    request: Request,
    db: Session = Depends(get_database),
    throttle: LoginThrottle = Depends(get_login_throttle),
):
    address = request.client.host if request.client else "unknown"
    wait = throttle.retry_after(address, user_data.username)
    if wait is not None:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed logins; try again later",
            headers={"Retry-After": str(wait)},
        )

    user = db.query(User).filter(User.username == user_data.username).first()
    if user is None:
        spend_password_check_time(user_data.password)
    if user is None or not verify_password(user_data.password, user.hashed_password):  # type: ignore
        throttle.record_failure(address, user_data.username)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )
    if not user.is_active:  # type: ignore
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is inactive",
        )

    throttle.record_success(address, user_data.username)
    access_token = create_access_token(data={"sub": user.username})
    ids_logger.info(f"User logged in: {user.username}")
    return Token(access_token=access_token, token_type="bearer")


@router.get(
    "/me",
    response_model=UserResponse,
    summary="Get current user",
    description="Get the currently authenticated user's details.",
)
def get_me(
    current_user: User = Depends(get_current_user),
):
    return current_user


@router.patch(
    "/me/password",
    response_model=Token,
    summary="Change password",
    description=(
        "Change the currently authenticated user's password. Requires the current "
        "password. Every existing session of the user ends; the response carries a "
        "new token for the one making the change."
    ),
)
def change_password(
    payload: PasswordChange,
    db: Session = Depends(get_database),
    current_user: User = Depends(get_current_user),
):
    if not verify_password(payload.current_password, current_user.hashed_password):  # type: ignore
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Current password is incorrect",
        )

    current_user.hashed_password = hash_password(payload.new_password)  # type: ignore
    current_user.password_changed_at = password_changed_now()  # type: ignore
    db.add(current_user)
    db.commit()

    ids_logger.info(f"Password changed for user: {current_user.username}")
    return Token(access_token=create_access_token(data={"sub": current_user.username}))
