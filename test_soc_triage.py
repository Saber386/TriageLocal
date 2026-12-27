import json
import unittest
from unittest import mock

import soc_triage as sc

ANSWER = {"evidence": ["Failed  password for root"], "summary": "s", "verdict": "malicious",
          "severity": "HIGH", "techniques": [{"name": "Brute Force", "id": "T1110"}], "next_steps": ["a", "b"]}
LOG = "sshd: Failed password for root from 203.0.113.45"


class CheckTests(unittest.TestCase):
    def test_keeps_real_technique_and_quote(self):
        result = sc.check(ANSWER, LOG)
        self.assertEqual(result["techniques"], [{"id": "T1110", "name": "Brute Force"}])
        self.assertEqual(result["warnings"], [])

    def test_removes_invented_technique_and_quote(self):
        result = sc.check({**ANSWER, "techniques": [{"name": "Magic", "id": "T9999"}], "evidence": ["made up"]}, LOG)
        self.assertEqual((result["techniques"], result["evidence"]), ([], []))
        self.assertEqual(len(result["warnings"]), 3)

    def test_name_and_id_must_agree(self):
        self.assertEqual(sc.find_technique("Brute Force", "T1560"), "T1110")
        self.assertEqual(sc.find_technique("Brute Force: Password Guessing", "T1110.001"), "T1110.001")
        self.assertIsNone(sc.find_technique("SSH Guessing", "T1560"))

    def test_clean_removes_terminal_escapes(self):
        self.assertEqual(sc.clean("a\x1b[31mb\x07\u202ec\u2066\n"), "a[31mbc\n")
        self.assertEqual(sc.clean("caf\u00e9 \u0939\u093f"), "caf\u00e9 \u0939\u093f")


class AnalyzeTests(unittest.TestCase):
    def reply(self, content):
        return mock.patch.object(sc, "ask", return_value={"message": {"content": content}})

    def test_empty_log(self):
        with self.assertRaises(sc.TriageError):
            sc.analyze(" \n")

    def test_bad_answer(self):
        with self.reply("{not json"), self.assertRaises(sc.TriageError):
            sc.analyze(LOG)

    def test_malformed_reports_are_refused(self):
        bad = [[], None, "x", {}] + [{**ANSWER, key: value} for key, value in (
            ("verdict", "fine"), ("verdict", []), ("severity", None), ("summary", 1), ("evidence", "text"),
            ("evidence", [1]), ("next_steps", None), ("next_steps", [{}]), ("techniques", {}),
            ("techniques", ["T1110"]), ("techniques", [{"name": "Brute Force", "id": 1110}]))]
        for answer in bad:
            with self.subTest(answer), self.reply(json.dumps(answer)):
                with self.assertRaisesRegex(sc.TriageError, "unusable answer"):
                    sc.analyze(LOG)

    def test_long_log_is_reported(self):
        with self.reply(json.dumps(ANSWER)):
            result = sc.analyze(LOG + "x" * sc.MAX_CHARS)
        self.assertIn("Only the first", result["warnings"][-1])
        self.assertIn("MALICIOUS", sc.render(result))


if __name__ == "__main__":
    unittest.main()
