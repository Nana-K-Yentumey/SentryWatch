"""Field types shared by the API schemas."""

from datetime import datetime, timezone
from typing import Annotated

from pydantic import AfterValidator


def as_utc(value: datetime) -> datetime:
    """
    Mark a stored time as UTC.

    The database stores UTC times without a timezone, and a browser reads a
    time without one as its own local time, which would shift every time
    shown in the dashboard by the viewer's offset from UTC.
    """
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


# A time stored in UTC, sent marked as UTC ("...Z").
UtcDateTime = Annotated[datetime, AfterValidator(as_utc)]
