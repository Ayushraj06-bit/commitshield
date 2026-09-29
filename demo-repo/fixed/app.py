"""Tiny user-lookup service used to demo CommitShield.

FIXED: parameterized SQL, and ping runs without a shell on a validated host name.
"""

import re
import sqlite3
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

import yaml

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE users (name TEXT, email TEXT)")
DB.execute("INSERT INTO users VALUES ('alice', 'alice@example.com')")

HOSTNAME = re.compile(r"^[A-Za-z0-9.-]{1,253}$")


def find_user(name: str) -> list:
    return DB.execute("SELECT name, email FROM users WHERE name = ?", (name,)).fetchall()


def ping(host: str) -> str:
    if not HOSTNAME.match(host):
        return "invalid host"
    return subprocess.run(["ping", "-c", "1", host], capture_output=True, text=True).stdout


def load_settings(path: str) -> dict:
    with open(path) as f:
        return yaml.safe_load(f)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        query = parse_qs(urlparse(self.path).query)
        if "host" in query:
            body = ping(query["host"][0])
        else:
            body = repr(find_user(query.get("name", [""])[0]))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body.encode())


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8080), Handler).serve_forever()
