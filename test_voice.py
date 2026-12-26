import contextlib
import io
import unittest
from unittest import mock

import chat
import voice


class VoiceTests(unittest.TestCase):
    def spoken(self, *pieces):
        with mock.patch.object(voice.subprocess, "Popen") as popen:
            speaker = voice.Speaker()
            for piece in pieces:
                speaker.add(piece)
            speaker.finish()
        return [call.args[0].decode().strip() for call in popen.return_value.stdin.write.call_args_list]

    def test_speaks_whole_sentences(self):
        self.assertEqual(self.spoken("Hel", "lo. How a", "re you? Fine"), ["Hello.", "How are you?", "Fine"])

    def test_addresses_are_not_split(self):
        self.assertEqual(self.spoken("Block 10.0.0.5 now."), ["Block 10.0.0.5 now."])

    def test_skips_code_and_markdown(self):
        text = "Run **this**:\n```bash\nrm x. y\n```\n1. See [docs](http://x)\n- `ls`\n---\n"
        self.assertEqual(self.spoken(*text), ["Run this:", "See docs", "ls"])

    def test_ctrl_c_stops_the_voice(self):
        def interrupted(*_):
            yield "Hi. "
            raise KeyboardInterrupt
        session = chat.Chat("m")
        session.voice = True
        with mock.patch.object(chat, "stream", interrupted), mock.patch.object(chat, "Speaker") as speaker, \
                contextlib.redirect_stdout(io.StringIO()):
            session.say("hello")
        speaker.return_value.stop.assert_called_once()
        self.assertEqual(session.history[-1]["content"], "Hi. ")

    def test_wake_phrase(self):
        self.assertEqual(voice.after_wake("Initiate Triage."), "")
        self.assertEqual(voice.after_wake("Hey, initiate triage, what is SUID?"), "what is SUID?")
        for other in ("Can you initiate the download?", "The nurse did triage.", ""):
            self.assertIsNone(voice.after_wake(other))

    def test_listening_conversation(self):
        session = chat.Chat("m")
        heard = ["just talking", "Initiate Triage.", "What is SUID?", "And SGID?", "", KeyboardInterrupt]
        with mock.patch.object(chat, "Ear") as ear, mock.patch.object(session, "say") as say, \
                mock.patch.object(session, "greet") as greet, mock.patch.object(chat, "missing", return_value=""), \
                mock.patch.object(chat, "missing_ear", return_value=""), contextlib.redirect_stdout(io.StringIO()):
            ear.return_value.hear.side_effect = heard
            session.listen()
        self.assertEqual([call.args[0] for call in say.call_args_list], ["What is SUID?", "And SGID?"])
        greet.assert_called_once()
        ear.return_value.stop.assert_called_once()
        self.assertFalse(session.voice)


if __name__ == "__main__":
    unittest.main()
