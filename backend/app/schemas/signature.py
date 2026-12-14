"""
Pydantic schemas for Signature API validation.

These schemas define the structure for API requests and responses
related to signature management.
"""

import re
from datetime import datetime
from typing import Annotated, Any, Literal, Optional

from pydantic import BaseModel, Field, StringConstraints, field_validator

from app.core.enums import SeverityLevel, ProtocolType


# TCP flag letters: FIN, SYN, RST, PSH, ACK, URG, ECE, CWR; optional
# trailing "+" for "at least these flags".
# A MITRE ATT&CK technique or sub-technique ID.
ATTCK_ID = r"^T\d{4}(\.\d{3})?$"

TCP_FLAGS_SETTING = re.compile(r"[FSRPAUEC]*\+?")


def check_tcp_flags(value: Optional[str]) -> Optional[str]:
    """
    Check a TCP flags setting and return it without surrounding spaces.

    Raises:
        ValueError: If it holds anything but flag letters and an optional
            trailing "+", or is a "+" with no flags
    """
    if value is None:
        return None
    setting = value.strip()
    if not TCP_FLAGS_SETTING.fullmatch(setting) or setting == "+":
        raise ValueError(
            "tcp_flags may hold only the letters F, S, R, P, A, U, E, C, "
            "optionally followed by '+'"
        )
    return setting


class SignatureBase(BaseModel):
    """
    Base schema with common signature fields.

    Used as a foundation for create and update schemas.
    """

    name: str = Field(
        ..., min_length=1, max_length=255, description="Unique signature name"
    )
    description: Optional[str] = Field(
        None, max_length=1000, description="Detailed description of the threat"
    )
    protocol: ProtocolType = Field(
        default=ProtocolType.ANY, description="Protocol to match"
    )
    source_ip: Optional[str] = Field(
        None, max_length=50, description="Source IP/CIDR pattern (null = any)"
    )
    source_port: Optional[str] = Field(
        None, max_length=50, description="Source port(s) to match"
    )
    dest_ip: Optional[str] = Field(
        None, max_length=50, description="Destination IP/CIDR pattern"
    )
    dest_port: Optional[str] = Field(
        None, max_length=50, description="Destination port(s) to match"
    )
    tcp_flags: Optional[str] = Field(
        None,
        max_length=20,
        description=(
            "TCP flags to match from F S R P A U E C: 'S' means exactly SYN, "
            "'S+' means at least SYN; empty matches any. E and C are ignored."
        ),
    )
    pattern: Optional[str] = Field(
        None, description="Regex pattern for payload matching"
    )
    severity: SeverityLevel = Field(
        default=SeverityLevel.MEDIUM, description="Threat severity level"
    )
    enabled: bool = Field(default=True, description="Whether signature is active")
    category: Optional[str] = Field(None, max_length=100, description="Threat category")
    reference: Optional[str] = Field(
        None, max_length=500, description="External reference (CVE, URL)"
    )
    applies_to: Optional[Literal["http_request"]] = Field(
        None,
        description="http_request: check only HTTP requests, URL-decoded before matching",
    )
    attck_ids: Optional[list[Annotated[str, StringConstraints(pattern=ATTCK_ID)]]] = Field(
        None, description="MITRE ATT&CK technique IDs, e.g. T1190 or T1059.004"
    )

    @field_validator("pattern")
    @classmethod
    def validate_regex_pattern(cls, v: Optional[str]) -> Optional[str]:
        """Validate that pattern is a valid regex."""
        if v is not None:
            import re

            try:
                re.compile(v)
            except re.error as e:
                raise ValueError(f"Invalid regex pattern: {e}") from e
        return v

    @field_validator("tcp_flags")
    @classmethod
    def validate_tcp_flags(cls, v: Optional[str]) -> Optional[str]:
        """Validate a TCP flags setting (see TCP_FLAGS_SETTING)."""
        return check_tcp_flags(v)


class SignatureCreate(SignatureBase):
    """
    Schema for creating a new signature.

    Inherits all fields from SignatureBase.
    """

    pass


class SignatureUpdate(BaseModel):
    """
    Schema for updating an existing signature.

    All fields are optional - only provided fields will be updated.
    """

    name: Optional[str] = Field(None, min_length=1, max_length=255)
    description: Optional[str] = Field(None, max_length=1000)
    protocol: Optional[ProtocolType] = None
    source_ip: Optional[str] = Field(None, max_length=50)
    source_port: Optional[str] = Field(None, max_length=50)
    dest_ip: Optional[str] = Field(None, max_length=50)
    dest_port: Optional[str] = Field(None, max_length=50)
    tcp_flags: Optional[str] = Field(None, max_length=20)
    pattern: Optional[str] = None
    severity: Optional[SeverityLevel] = None
    enabled: Optional[bool] = None
    category: Optional[str] = Field(None, max_length=100)
    reference: Optional[str] = Field(None, max_length=500)
    applies_to: Optional[Literal["http_request"]] = None
    attck_ids: Optional[list[Annotated[str, StringConstraints(pattern=ATTCK_ID)]]] = None

    @field_validator("pattern")
    @classmethod
    def validate_regex_pattern(cls, v: Optional[str]) -> Optional[str]:
        """Validate that pattern is a valid regex if provided."""
        if v is not None:
            import re

            try:
                re.compile(v)
            except re.error as e:
                raise ValueError(f"Invalid regex pattern: {e}") from e
        return v

    @field_validator("tcp_flags")
    @classmethod
    def validate_tcp_flags(cls, v: Optional[str]) -> Optional[str]:
        """Validate a TCP flags setting (see TCP_FLAGS_SETTING)."""
        return check_tcp_flags(v)


class SignatureResponse(SignatureBase):
    """
    Schema for signature API responses.

    Includes database-generated fields like ID and timestamps.
    """

    id: str = Field(..., description="Unique signature ID")
    kind: str = Field(
        "content", description="content (per-packet rule) or behaviour (built-in detector)"
    )
    params: Optional[dict[str, Any]] = Field(
        None, description="Thresholds a behaviour detector runs with"
    )
    created_at: datetime = Field(..., description="Creation timestamp")
    updated_at: datetime = Field(..., description="Last update timestamp")

    class Config:
        from_attributes = True  # Enable ORM mode


class SignatureList(BaseModel):
    """Schema for paginated signature list response."""

    total: int = Field(..., description="Total number of signatures")
    page: int = Field(..., description="Current page number")
    page_size: int = Field(..., description="Number of items per page")
    signatures: list[SignatureResponse] = Field(..., description="List of signatures")
