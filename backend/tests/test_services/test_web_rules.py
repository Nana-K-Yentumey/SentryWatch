"""
Tests for the built-in web-attack rules in app/signatures/default.json.

Each rule must catch attack requests, plain or URL-encoded, and must stay
quiet on look-alike requests. The examples here are written independently
of the lab's held-out recording, so scoring that recording stays a fair
check.
"""

from pathlib import Path
from urllib.parse import quote

import pytest

from app.detection.rules import load_enabled_signatures
from app.services.matcher import SignatureMatcher
from app.services.parser import ParsedPacket

RULES_DIR = Path(__file__).resolve().parents[2] / "app" / "signatures"
WEB_RULES = {
    s.name: s for s in load_enabled_signatures(RULES_DIR) if s.applies_to == "http_request"
}


def request(query: str, encode: bool = True, path: str = "/search") -> ParsedPacket:
    """A GET request to port 8080 whose query string is sent URL-encoded."""
    query = quote(query, safe="=&") if encode else query
    return ParsedPacket(
        timestamp=0.0,
        protocol="TCP",
        source_ip="10.0.0.1",
        source_port=40000,
        dest_ip="10.0.0.2",
        dest_port=8080,
        payload_text=f"GET {path}?{query} HTTP/1.1\r\nHost: shop\r\n\r\n",
        payload_hex="",
        payload_size=0,
        flags="PA",
        icmp_type=None,
        icmp_code=None,
        raw_hex="",
    )


def fires(rule_name: str, packet: ParsedPacket) -> bool:
    matches = SignatureMatcher().match_packet(packet, [WEB_RULES[rule_name]])
    return bool(matches)


def test_all_four_web_rules_apply_to_http_requests():
    assert set(WEB_RULES) == {
        "SQL Injection Attempt",
        "XSS Attempt Detection",
        "Directory Traversal Attempt",
        "Shell Command Injection",
    }


CASES = {
    "SQL Injection Attempt": (
        [
            "id=1' OR '1'='1",
            "q=a' UNION SELECT username,password FROM users--",
            "q=1;DROP TABLE accounts",
            "q=1' AND SLEEP(3)--",
            "id=5 and 1=1",
            "q=x'--",
            "q=1 WAITFOR DELAY '0:0:5'",
            # Second revision: structures sqlmap uses in boolean and error tests.
            "q=tea AND (SELECT 7 FROM dual)",
            "q=tea RLIKE (SELECT 1)",
            "q=tea,(SELECT 2)",
            "q=1 AND (CASE WHEN 3=3 THEN 1 ELSE 0 END)",
            "q=tea AND 12 BETWEEN 12 AND 12",
            "q=tea' ORDER BY 4--",
            "q=tea AND EXTRACTVALUE(1,CONCAT(0x5c,user()))",
            "q=tea') AND ('abcd'='abcd",
            "q=tea AND (7=7)",
        ],
        [
            "q=select from the menu",
            "q=delete from my order",
            "q=drop my table reservation",
            "q=insert into cart",
            "name=O'Brien",
            "q=union station",
            "q=rock and roll",
            "q=table for 2",
            "q=sides: (select one)",
            "q=case when rain is forecast",
            "q=open between 9 and 5",
            "q=sort by name",
            "q=pasta (or rice)",
            "q=chef's special) and dessert",
        ],
    ),
    "XSS Attempt Detection": (
        [
            "q=<script>alert(1)</script>",
            "q=<img src=x onerror=alert(1)>",
            "q=<svg onload=alert(1)>",
            "url=javascript:alert(document.cookie)",
            "q=<details/ontoggle=alert(1) open>",
        ],
        [
            "q=chicken <3",
            "q=2 < 3 and 4 > 1",
            "q=<b>bold</b> specials",
            "q=description of the onion soup",
        ],
    ),
    "Directory Traversal Attempt": (
        [
            "file=../../etc/passwd",
            "file=..\\..\\boot.ini",
            "file=/etc/shadow",
            "file=c:/windows/win.ini",
        ],
        [
            "q=pages 1..5",
            "path=docs/readme.txt",
            "q=etc and so on",
            "q=wait...",
        ],
    ),
    "Shell Command Injection": (
        [
            "host=127.0.0.1;cat /etc/passwd",
            "host=1|whoami",
            "host=$(id)",
            "host=1&&curl http://x/y",
            "host=1;${IFS}uname",
            "host=x /dev/tcp/10.0.0.9/4444",
        ],
        [
            "a=1&id=5",
            "q=fish and chips",
            "q=salt; pepper",
            "q=rock | roll",
            "q=cat food",
            "q=the shell beach",
        ],
    ),
}


@pytest.mark.parametrize(
    "rule,query",
    [(rule, q) for rule, (attacks, _) in CASES.items() for q in attacks],
)
class TestCatchesAttacks:
    def test_plain(self, rule, query):
        assert fires(rule, request(query, encode=False))

    def test_url_encoded(self, rule, query):
        assert fires(rule, request(query))

    def test_double_encoded(self, rule, query):
        assert fires(rule, request(quote(quote(query, safe="=&"), safe="=&"), encode=False))


@pytest.mark.parametrize(
    "rule,query",
    [(rule, q) for rule, (_, lookalikes) in CASES.items() for q in lookalikes],
)
def test_ignores_lookalikes(rule, query):
    assert not fires(rule, request(query))


def test_sql_comments_used_as_spaces_are_seen_through():
    assert fires("SQL Injection Attempt", request("q=1'/**/OR/**/'a'='a", encode=False))


def test_server_responses_are_never_checked():
    response = request("q=<script>alert(1)</script>", encode=False)
    response.payload_text = "HTTP/1.1 200 OK\r\n\r\n<script>alert(1)</script>"

    assert not fires("XSS Attempt Detection", response)
