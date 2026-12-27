import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

import socdesk
from soc_triage import TriageError

ROW = {"id": "abc", "referenceNumber": 1, "severity": "HIGH", "status": "OPEN", "title": "Brute\x1b[31m force"}
DETAIL = {**ROW, "type": "BRUTE_FORCE", "createdAt": "2026-12-26", "sourceIp": "203.0.113.45", "description": "Many logins",
          "techniques": [{"id": "T1110", "name": "Brute Force"}],
          "comments": [{"author": {"name": "Ana"}, "content": "Checking"}]}


class SOCDeskTests(unittest.TestCase):
    def setUp(self):
        with mock.patch.object(socdesk, "settings", return_value={"SOCDESK_EMAIL": "a", "SOCDESK_PASSWORD": "b"}):
            self.desk = socdesk.SOCDesk()

    def test_refuses_accounts_that_can_edit(self):
        for role in ("ANALYST", "ADMIN"):
            session = {"user": {"role": role}, "token": "t"}
            with mock.patch.object(self.desk, "request", return_value=session), self.assertRaises(TriageError):
                self.desk.get("/incidents")
            self.assertIsNone(self.desk.token)

    def test_resolved_incidents_are_hidden_unless_searched(self):
        data = {"incidents": [ROW, {**ROW, "status": "RESOLVED"}], "pagination": {"total": 2}}
        with mock.patch.object(self.desk, "get", return_value=data):
            self.assertEqual(len(self.desk.incidents()[0]), 1)
            self.assertEqual(len(self.desk.incidents("brute")[0]), 2)
            self.assertEqual(self.desk.incidents()[1:], (2, 2))

    def test_number_must_match_exactly(self):
        with mock.patch.object(self.desk, "incidents", return_value=([{**ROW, "referenceNumber": 12}], 1, 1)):
            with self.assertRaises(TriageError):
                self.desk.incident(1)

    def test_describe(self):
        text = socdesk.describe(DETAIL)
        self.assertNotIn("\x1b", text)
        for part in ("INC-1", "203.0.113.45", "T1110 Brute Force", "Many logins", "Ana: Checking"):
            self.assertIn(part, text)

    def test_malformed_replies_are_explained(self):
        for data in ({}, {"incidents": None}, {"incidents": [ROW]}, {"incidents": ["x"], "pagination": {"total": 1}},
                     {"incidents": [{**ROW, "title": None}], "pagination": {"total": 1}},
                     {"incidents": [{**ROW, "assignee": {}}], "pagination": {"total": 1}},
                     {"incidents": [ROW], "pagination": {"total": "1"}}):
            with self.subTest(data), mock.patch.object(self.desk, "get", return_value=data):
                self.assertRaises(TriageError, self.desk.incidents)
        socdesk.check_detail(DETAIL)
        for key, value in (("techniques", None), ("techniques", [{}]), ("comments", [{"author": None}]),
                           ("description", None), ("sourceIp", 5)):
            with self.subTest(key=key, value=value), self.assertRaises(TriageError):
                socdesk.check_detail({**DETAIL, key: value})

    def test_bad_sessions_are_refused_without_showing_the_token(self):
        for session in ({}, {"user": None}, {"user": {}}, {"user": {"role": "VIEWER"}},
                        {"user": {"role": "VIEWER"}, "token": "secret\n"}):
            with self.subTest(session), mock.patch.object(self.desk, "request", return_value=session):
                with self.assertRaises(TriageError) as caught:
                    self.desk.get("/incidents")
                self.assertNotIn("secret", str(caught.exception))
                self.assertIsNone(self.desk.token)

    def test_an_expired_session_is_retried_only_once(self):
        self.desk.token = "old"
        session = {"user": {"role": "VIEWER"}, "token": "new"}
        replies = [socdesk.SessionExpired(), session, {"ok": 1}]
        with mock.patch.object(self.desk, "request", side_effect=replies):
            self.assertEqual(self.desk.get("/x"), {"ok": 1})
        replies = [socdesk.SessionExpired(), session, socdesk.SessionExpired()]
        with mock.patch.object(self.desk, "request", side_effect=replies), self.assertRaises(TriageError):
            self.desk.get("/x")


class AddressTests(unittest.TestCase):
    def test_plain_http_is_only_for_this_computer(self):
        for url in ("http://localhost:5000/api", "http://127.0.0.1/api", "http://[::1]:5000/api",
                    "https://socdesk.example.com/api"):
            self.assertEqual(socdesk.check_url(url), url)
        for url in ("http://socdesk.example.com/api", "http://192.168.1.5/api", "http://localhost.example.com",
                    "http://127.0.0.1@example.com", "HTTP://example.com", "ftp://localhost", "localhost:5000", "",
                    "http://localhost:port", "https://user:secret@example.com"):
            with self.subTest(url), self.assertRaises(TriageError) as caught:
                socdesk.check_url(url)
            self.assertNotIn("secret", str(caught.exception))


class ServerTests(unittest.TestCase):
    """Talk to a real local server, to test what urllib itself does."""

    def ask(self, status, body, **headers):
        seen = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.path)
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_):
                pass

        server = HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
        config = {"SOCDESK_EMAIL": "a", "SOCDESK_PASSWORD": "hunter2",
                  "SOCDESK_URL": f"http://127.0.0.1:{server.server_port}"}
        try:
            with mock.patch.object(socdesk, "settings", return_value=config):
                desk = socdesk.SOCDesk()
            desk.token = "secret-token"
            with self.assertRaises(TriageError) as caught:
                desk.request("/start")
        finally:
            server.shutdown()
            server.server_close()
        return str(caught.exception), seen

    def test_redirects_are_not_followed(self):
        message, seen = self.ask(302, b"", Location="/elsewhere")
        self.assertIn("redirected", message)
        self.assertEqual(seen, ["/start"])

    def test_bad_bodies_are_explained(self):
        for body in (b"<html>", b"[]", b"{}", b'{"data": []}', b"\xff"):
            with self.subTest(body):
                self.assertIn("SOCDesk", self.ask(200, body)[0])

    def test_secrets_are_hidden_in_server_errors(self):
        message, _ = self.ask(500, b'{"message": "hunter2 secret-token"}')
        self.assertEqual(message, "SOCDesk said 500: [hidden] [hidden]")


if __name__ == "__main__":
    unittest.main()
