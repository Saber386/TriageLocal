import contextlib
import io
import unittest
from unittest import mock

import chat
from soc_triage import TriageError


def quiet(function, *args):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        function(*args)
    return out.getvalue()


class ChatTests(unittest.TestCase):
    def setUp(self):
        self.chat = chat.Chat("m")

    def test_remembers_conversation(self):
        with mock.patch.object(chat, "stream", return_value=iter(["Hel", "lo"])):
            self.assertEqual(quiet(self.chat.say, "hi"), "Hello\n")
        self.assertEqual([m["content"] for m in self.chat.history], ["hi", "Hello"])

    def test_failed_message_is_forgotten(self):
        with mock.patch.object(chat, "stream", side_effect=TriageError("down")), self.assertRaises(TriageError):
            quiet(self.chat.say, "hi")
        self.assertEqual(self.chat.history, [])

    def test_old_messages_are_trimmed_but_log_stays(self):
        self.chat.log = [{"role": "user", "content": "LOG"}]
        self.chat.history = [{"role": "user", "content": str(i) * 3000} for i in range(5)]
        sent = [m["content"][:3] for m in self.chat.messages()]
        self.assertEqual(sent[1:], ["LOG", "333", "444"])

    def test_log_report_is_kept_for_follow_ups(self):
        with mock.patch.object(chat, "analyze"), mock.patch.object(chat, "render", return_value="REPORT"):
            quiet(self.chat.triage, "x" * (chat.LOG_CHARS + 50))
        log, report = self.chat.messages()[1:]
        self.assertEqual(log["content"].count("x"), chat.LOG_CHARS)
        self.assertEqual(report["content"], "REPORT")

    def test_commands(self):
        self.assertFalse(chat.handle(self.chat, "/bye"))
        self.assertIn("Unknown command", quiet(chat.handle, self.chat, "/nope"))


if __name__ == "__main__":
    unittest.main()
