import ipaddress
from datetime import datetime, timezone
from typing import Optional

from pydantic import BaseModel, Field, field_serializer, field_validator


class FirewallBlockRequest(BaseModel):
    ip_address: str = Field(
        ...,
        min_length=7,
        max_length=50,
        description="IP address to block",
    )
    reason: Optional[str] = Field(
        None,
        max_length=500,
        description="Reason for blocking",
    )

    @field_validator("ip_address")
    @classmethod
    def validate_ip(cls, ip: str) -> str:
        try:
            ipaddress.ip_address(ip)
        except ValueError as exc:
            raise ValueError("Invalid IP address") from exc
        return ip


class FirewallBlockResponse(BaseModel):
    id: str
    ip_address: str
    reason: Optional[str] = None
    alert_count: int
    blocked_at: datetime = Field(..., validation_alias="created_at")
    expires_at: Optional[datetime] = Field(
        None, description="When an automatic block ends; empty for manual blocks"
    )

    model_config = {"from_attributes": True}

    @field_serializer("blocked_at")
    def _serialize_blocked_at(self, value: datetime) -> str:
        return _as_utc(value).isoformat()

    @field_serializer("expires_at")
    def _serialize_expires_at(self, value: Optional[datetime]) -> Optional[str]:
        return _as_utc(value).isoformat() if value else None


def _as_utc(value: datetime) -> datetime:
    """
    Mark a stored time as UTC. SQLite returns times without a timezone, and
    a browser reads a time without one as local time.
    """
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


class FirewallBlockList(BaseModel):
    total: int
    blocked_ips: list[FirewallBlockResponse]


class FirewallUnblockResponse(BaseModel):
    ip_address: str
    status: str
    message: str
