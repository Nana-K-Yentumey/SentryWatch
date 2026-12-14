"""
Recognising and decoding HTTP requests for content rules.

Browsers and attack tools URL-encode what they send (`%3Cscript%3E`), so
rules that look for attack text must see the decoded request. Decoding runs
twice to undo double encoding, and SQL comments (`/*...*/`) become spaces
because tools use them in place of spaces to slip past pattern matching.
"""

import re
from functools import lru_cache
from typing import Optional
from urllib.parse import unquote_plus

APPLIES_TO_HTTP_REQUEST = "http_request"

_REQUEST_START = re.compile(r"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) ")
# A comment never spans lines: a URL can't hold a raw newline, and without
# this limit a "/*" in the query would pair with the "*/" of a header such
# as "Accept: */*" and swallow everything in between.
_SQL_COMMENT = re.compile(r"/\*[^\r\n]*?\*/")
_DECODE_ROUNDS = 2


def is_http_request(text: Optional[str]) -> bool:
    """Whether a payload starts an HTTP request (a method, then a space)."""
    return bool(text) and _REQUEST_START.match(text) is not None  # type: ignore[arg-type]


@lru_cache(maxsize=512)
def normalise_http_request(text: str) -> str:
    """
    Decode an HTTP request the way content rules should see it.

    URL-decodes twice ('+' becomes a space) and replaces SQL comments with
    spaces. The result is for matching only; it is never stored.

    Args:
        text: Request payload text

    Returns:
        str: Decoded request text
    """
    decoded = text
    for _ in range(_DECODE_ROUNDS):
        decoded = unquote_plus(decoded)
    return _SQL_COMMENT.sub(" ", decoded)


def request_text_for_rules(payload_text: Optional[str]) -> Optional[str]:
    """The decoded request if the payload is an HTTP request, else None."""
    if not is_http_request(payload_text):
        return None
    return normalise_http_request(payload_text)  # type: ignore[arg-type]
