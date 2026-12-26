import unittest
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

    def test_number_must_match_exactly(self):
        with mock.patch.object(self.desk, "incidents", return_value=([{**ROW, "referenceNumber": 12}], 1)):
            with self.assertRaises(TriageError):
                self.desk.incident(1)

    def test_describe(self):
        text = socdesk.describe(DETAIL)
        self.assertNotIn("\x1b", text)
        for part in ("INC-1", "203.0.113.45", "T1110 Brute Force", "Many logins", "Ana: Checking"):
            self.assertIn(part, text)


if __name__ == "__main__":
    unittest.main()
