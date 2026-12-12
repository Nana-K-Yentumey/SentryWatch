"""
A small restaurant web app for the lab victim to serve.

It gives attack tools something realistic to talk to: a search box, a login
form, a password-protected admin page and a host-check form. It is NOT
vulnerable on purpose. Nothing is passed to a database or a shell; user
input is only escaped and echoed. The lab measures whether attacks are
*detected* on the network, not whether they succeed.
"""

import base64
import hmac
import ipaddress
import os

from flask import Flask, Response, request
from markupsafe import escape

app = Flask(__name__)

MENU = [
    "Pasta primavera",
    "Tomato soup",
    "Grilled salmon",
    "Vegan curry",
    "Chocolate cake",
]
ADMIN_USER = "admin"
ADMIN_PASSWORD = os.environ.get("LAB_ADMIN_PASSWORD", "")

PAGE = """<!doctype html>
<html><head><title>Lab Bistro</title></head><body>
<h1>Lab Bistro</h1>
{body}
<form action="/search"><input name="q"><button>Search the menu</button></form>
<form action="/login" method="post">
  <input name="username"><input name="password" type="password">
  <button>Staff login</button>
</form>
</body></html>"""


def page(body: str, status: int = 200) -> Response:
    return Response(PAGE.format(body=body), status=status, mimetype="text/html")


@app.get("/")
def index() -> Response:
    items = "".join(f"<li>{escape(item)}</li>" for item in MENU)
    return page(f"<ul>{items}</ul>")


@app.get("/search")
def search() -> Response:
    query = request.args.get("q", "")
    words = query.lower().split()
    hits = [item for item in MENU if any(word in item.lower() for word in words)]
    items = "".join(f"<li>{escape(item)}</li>" for item in hits) or "<li>No dishes found</li>"
    return page(f"<p>Results for {escape(query)}</p><ul>{items}</ul>")


@app.post("/login")
def login() -> Response:
    # Staff login is never enabled in the lab, so every attempt fails. Like
    # most real login forms, a failure is a normal page, not an HTTP error.
    return page("<p>Invalid username or password</p>")


@app.get("/admin")
def admin() -> Response:
    header = request.headers.get("Authorization", "")
    if header.startswith("Basic "):
        try:
            user, _, password = base64.b64decode(header[6:]).decode().partition(":")
        except (ValueError, UnicodeDecodeError):
            user, password = "", ""
        if user == ADMIN_USER and ADMIN_PASSWORD and hmac.compare_digest(
            password, ADMIN_PASSWORD
        ):
            return page("<p>Kitchen dashboard: all orders on time.</p>")
    return Response(
        "Authentication required",
        status=401,
        headers={"WWW-Authenticate": 'Basic realm="Lab Bistro admin"'},
    )


@app.get("/ping")
def ping() -> Response:
    host = request.args.get("host", "")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return page("<p>Please enter an IP address.</p>", status=400)
    return page(f"<p>Host check for {escape(host)} queued.</p>")


@app.get("/health")
def health() -> Response:
    return Response("ok", mimetype="text/plain")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)
