#!/usr/bin/env python3
"""Мини-стенд для проверки urlscan.py. Только для localhost."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

PORT = 8765

HOME = """<!doctype html>
<html><head><title>urlscan demo</title></head><body>
<h1>Demo</h1>
<a href="/search?q=test&next=https%3A%2F%2Fexample.com%2Fhome">search</a>
<a href="/plain?page=2">plain</a>
<a href="/go?redirect=https://example.com/x">go</a>
<img src="/proxy?src=https://cdn.example.com/a.png">
<form action="/go" method="get">
  <input name="redirect" value="/dashboard">
  <input name="q" value="hello">
</form>
<form action="/api/fetch" method="post">
  <input type="hidden" name="csrf_token" value="tok123">
  <input name="target_url" value="https://example.com/data">
  <textarea name="note">hello</textarea>
</form>
<script>
var api = "/api/proxy?url=https://example.com/script";
</script>
</body></html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body=b"", headers=None):
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == "/":
            self._send(200, HOME.encode())
        elif url.path == "/robots.txt":
            self._send(200, b"User-agent: *\nAllow: /\n")
        elif url.path == "/go":
            target = query.get("redirect", [""])[0]
            if target.startswith(("http://", "https://")):
                self._send(302, b"", {"Location": target})
            else:
                self._send(200, ("redirect=" + target).encode())
        elif url.path in ("/search", "/proxy", "/plain"):
            self._send(200, ("query=" + url.query).encode())
        else:
            self._send(404, b"not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", "replace")
        self._send(200, ("posted=" + body).encode())


if __name__ == "__main__":
    print(f"http://127.0.0.1:{PORT}/")
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
