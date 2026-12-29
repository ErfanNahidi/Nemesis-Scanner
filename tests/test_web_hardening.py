# =============================================================================
#  Nemesis Scanner 4.2.1 - Copyright (c) 2026 Erfan Nahidi
#  Author: Erfan Nahidi | https://github.com/ErfanNahidi/Nemesis-Scanner
#  Personal project of Erfan Nahidi. All rights reserved.
#  Do not remove this notice. Redistribution without written permission
#  from the author is prohibited. See LICENSE for terms.
# =============================================================================
"""Regression tests for web hardening checks."""
import struct
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

from core.core import check_http_cookie_flags, check_http_dangerous_methods
from core.webintel import check_zone_transfer


class _CookieHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Set-Cookie", "a=1; Path=/")
        self.send_header("Set-Cookie", "b=2; Path=/")
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


class TestCookieHeaders(unittest.TestCase):
    def test_multiple_set_cookie_headers_are_all_checked(self):
        server = HTTPServer(("127.0.0.1", 0), _CookieHandler)
        port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            issues = check_http_cookie_flags("127.0.0.1", port, use_ssl=False)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
        self.assertTrue(any("'a'" in issue for issue in issues), issues)
        self.assertTrue(any("'b'" in issue for issue in issues), issues)


class TestDangerousMethods(unittest.TestCase):
    def test_options_compact_allow_header(self):
        responses = {
            "GET": ({}, "HTTP/1.1 200 OK", b""),
            "OPTIONS": ({"allow": "PUT,DELETE,GET"}, "HTTP/1.1 200 OK", b""),
        }

        def fake_request(host, port, use_ssl=False, method="GET", path="/", timeout=5.0):
            return responses.get(method, ({}, "HTTP/1.1 200 OK", b""))

        with mock.patch("core.core._http_request", side_effect=fake_request):
            issues = check_http_dangerous_methods("127.0.0.1", 80, use_ssl=False)
        self.assertTrue(any("PUT" in issue for issue in issues), issues)
        self.assertTrue(any("DELETE" in issue for issue in issues), issues)


class _FakeSocket:
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def sendall(self, data):
        pass


def _dns_response(txid, answers, extra=b""):
    header = struct.pack(">HHHHHH", txid, 0x8180, 1, answers, 0, 0)
    return header + extra


class TestZoneTransfer(unittest.TestCase):
    def _check(self, response):
        with mock.patch("core.webintel.dns_enumerate", return_value={"NS": ["ns.example.com"]}), \
                mock.patch("core.webintel.socket.gethostbyname", return_value="127.0.0.1"), \
                mock.patch("core.webintel.socket.create_connection", return_value=_FakeSocket()), \
                mock.patch("core.webintel._recv_dns_tcp", return_value=response), \
                mock.patch("core.webintel._build_axfr_query", return_value=b"\x12\x34" + b"\x00" * 20):
            return check_zone_transfer("example.com")

    def test_zero_answers_is_not_a_zone_transfer(self):
        # rcode 0 and >512 bytes but ANCOUNT 0: not a zone dump.
        result = self._check(_dns_response(0x1234, 0, b"A" * 600))
        self.assertEqual(result["vulnerable"], [])

    def test_answers_present_is_a_zone_transfer(self):
        result = self._check(_dns_response(0x1234, 2, b"B" * 100))
        self.assertEqual(result["vulnerable"], ["ns.example.com"])


if __name__ == "__main__":
    unittest.main()