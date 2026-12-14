"""Tests for recognising and decoding HTTP requests for content rules."""

import pytest

from app.services.http_request import (
    is_http_request,
    normalise_http_request,
    request_text_for_rules,
)


class TestIsHttpRequest:
    @pytest.mark.parametrize("method", ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"])
    def test_request_methods(self, method):
        assert is_http_request(f"{method} /path HTTP/1.1\r\n")

    @pytest.mark.parametrize(
        "text",
        ["HTTP/1.1 200 OK\r\n", "get / HTTP/1.1", "GETX / HTTP/1.1", "", None, "SSH-2.0-OpenSSH"],
    )
    def test_everything_else(self, text):
        assert not is_http_request(text)


class TestNormaliseHttpRequest:
    def test_url_decodes(self):
        assert "<script>" in normalise_http_request("GET /?q=%3Cscript%3E HTTP/1.1")

    def test_plus_becomes_space(self):
        assert "select from" in normalise_http_request("GET /?q=select+from HTTP/1.1")

    def test_double_encoding_is_undone(self):
        assert "../" in normalise_http_request("GET /?f=%252e%252e%252f HTTP/1.1")

    def test_sql_comments_become_spaces(self):
        text = normalise_http_request("GET /?q=1/**/union/*x*/select HTTP/1.1")

        assert "1 union select" in text

    def test_comment_doesnt_reach_into_the_headers(self):
        text = normalise_http_request(
            "GET /?q=admin'/* HTTP/1.1\r\nAccept: */*\r\nHost: shop\r\n\r\n"
        )

        assert "admin'/* HTTP/1.1" in text
        assert "Host: shop" in text

    def test_newlines_survive(self):
        assert "1\nid" in normalise_http_request("GET /?h=1%0Aid HTTP/1.1")


class TestRequestTextForRules:
    def test_decodes_requests(self):
        assert request_text_for_rules("GET /?q=%27 HTTP/1.1") == "GET /?q=' HTTP/1.1"

    def test_non_requests_give_nothing(self):
        assert request_text_for_rules("HTTP/1.1 200 OK\r\n\r\n<script>") is None
