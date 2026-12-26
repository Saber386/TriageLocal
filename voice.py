"""Speak answers aloud with Piper and hear questions with Whisper. Nothing leaves your machine."""
import re
import shutil
import subprocess
from pathlib import Path

MODEL = Path.home() / ".local/share/piper/en_US-lessac-medium.onnx"
PIPER = ["piper", "-m", str(MODEL), "--output-raw"]
PLAYER = ["pw-cat", "--playback", "--raw", "--rate", "22050", "--channels", "1", "--format", "s16", "-"]
EAR_HOME = Path.home() / ".local/share/triage-listen"
EAR = [str(EAR_HOME / "venv/bin/python"), str(Path(__file__).with_name("listen.py"))]
WAKE = re.compile(r"\binitiat\w*\W+tri\w*\W*", re.IGNORECASE)  # forgiving, because speech is misheard


def missing():
    """Name what is not installed, or return an empty string when the voice can work."""
    parts = [command[0] for command in (PIPER, PLAYER) if not shutil.which(command[0])]
    return ", ".join(parts + [str(MODEL)] * (not MODEL.exists()))


def missing_ear():
    """Like missing(), for listening."""
    return ", ".join(str(path) for path in (Path(EAR[0]), EAR_HOME / "whisper/model.bin") if not path.exists())


def after_wake(text):
    """Return what was said after "Initiate Triage", or None if it was not said."""
    found = WAKE.search(text)
    return text[found.end():] if found else None


def plain(text):
    """Remove Markdown that sounds bad read aloud."""
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"^\s*(#+|[-+*]|\d+\.)\s", "", text)
    return " ".join(re.sub(r"[*`]", "", text).replace("|", " ").split())


class Speaker:
    """Speaks one answer, sentence by sentence, while it is still being written."""

    def __init__(self):
        self.waiting = ""
        self.in_code = False
        self.piper = subprocess.Popen(
            PIPER, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try:
            self.player = subprocess.Popen(PLAYER, stdin=self.piper.stdout, stderr=subprocess.DEVNULL)
        except OSError:
            self.piper.kill()
            raise
        self.piper.stdout.close()

    def add(self, piece):
        *ready, self.waiting = re.split(r"(?<=[.!?])[ \t]+|\n", self.waiting + piece)
        for sentence in ready:
            self.speak(sentence)

    def speak(self, sentence):
        if sentence.lstrip().startswith("```"):
            self.in_code = not self.in_code
            return
        text = plain(sentence)
        if self.in_code or not re.search(r"\w", text) or re.fullmatch(r"\d+\.", text):
            return
        try:
            self.piper.stdin.write(text.encode() + b"\n")
            self.piper.stdin.flush()
        except BrokenPipeError:
            pass  # the voice died; finish() reports it and the written answer goes on

    def finish(self):
        """Say what is left and wait until it has been heard. Return False if the voice failed."""
        self.speak(self.waiting)
        self.close()
        return self.piper.wait() == 0 and self.player.wait() == 0

    def close(self):
        try:
            self.piper.stdin.close()
        except BrokenPipeError:
            pass

    def stop(self):
        """Go silent at once. Safe to call after finish()."""
        for process in (self.player, self.piper):
            process.kill()
            process.wait()
        self.close()


class Ear:
    """Hears one sentence at a time through the microphone."""

    def __init__(self):
        # A separate session, so Ctrl+C during an answer does not end listening too.
        self.process = subprocess.Popen(
            EAR, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
            start_new_session=True)

    def read(self):
        line = self.process.stdout.readline()
        if not line:
            raise OSError("Listening stopped. Check the microphone.")
        return line.strip()

    def hear(self, wait=0):
        """Return the next thing said, or an empty string after `wait` quiet seconds (0 waits forever)."""
        self.process.stdin.write(f"{wait}\n")
        self.process.stdin.flush()
        return self.read()

    def stop(self):
        self.process.kill()
        self.process.wait()
