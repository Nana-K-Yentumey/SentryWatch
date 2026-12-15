from typing import Optional

from pydantic import BaseModel, ConfigDict, Field

from app.core.auth import MIN_PASSWORD_LENGTH
from app.schemas.types import UtcDateTime


class UserCreate(BaseModel):
    username: str = Field(..., min_length=3, max_length=50, description="Unique username")
    password: str = Field(
        ..., min_length=MIN_PASSWORD_LENGTH, max_length=100, description="Password"
    )


class LoginRequest(BaseModel):
    # No minimum length: accounts made before the 12-character rule can still log in.
    username: str = Field(..., min_length=1, max_length=50, description="Username")
    password: str = Field(..., min_length=1, max_length=100, description="Password")


class PasswordChange(BaseModel):
    current_password: str = Field(..., max_length=100, description="Current password")
    new_password: str = Field(
        ..., min_length=MIN_PASSWORD_LENGTH, max_length=100, description="New password"
    )


class UserResponse(BaseModel):
    id: str = Field(..., description="Unique user ID")
    username: str = Field(..., description="Username")
    is_active: bool = Field(..., description="Whether user is active")
    created_at: UtcDateTime = Field(..., description="Account creation time")

    model_config = ConfigDict(from_attributes=True)


class Token(BaseModel):
    access_token: str = Field(..., description="JWT access token")
    token_type: str = Field(default="bearer", description="Token type")


class TokenData(BaseModel):
    username: Optional[str] = None
